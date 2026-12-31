import AppKit
import LockTightKit
import SwiftUI

/// Preferences, kept in UserDefaults.
@MainActor @Observable
final class AppSettings {
    @ObservationIgnored private let d: UserDefaults

    /// Minutes after unlocking; nil = never.
    var autoLockMinutes: Int? { didSet { d.set(autoLockMinutes ?? 0, forKey: "autoLockMinutes") } }
    /// A notification a few minutes before that.
    var autoLockNotice: Bool { didSet { d.set(autoLockNotice, forKey: "autoLockNotice") } }
    /// The person has answered whether LockTight should open at login.
    var askedAboutLogin: Bool { didSet { d.set(askedAboutLogin, forKey: "askedAboutLogin") } }
    /// The person wants no notifications.
    var askedAboutNotifications: Bool { didSet { d.set(askedAboutNotifications, forKey: "askedAboutNotifications") } }
    /// The person knows what older encryption means for sharing, and does not want to read it again.
    var tls12NoteHidden: Bool { didSet { d.set(tls12NoteHidden, forKey: "tls12NoteHidden") } }
    var onSleep: SleepLock { didSet { d.set(onSleep.rawValue, forKey: "onSleep") } }
    var internetMode: InternetMode { didSet { d.set(internetMode.rawValue, forKey: "internetMode") } }
    var ssdCache: UInt64 { didSet { d.set(Double(ssdCache), forKey: "ssdCache") } }
    var ramCache: UInt64 { didSet { d.set(Double(ramCache), forKey: "ramCache") } }
    var zipFolders: Bool { didSet { d.set(zipFolders, forKey: "zipFolders") } }
    var selectedVault: String? { didSet { d.set(selectedVault, forKey: "selectedVault") } }
    /// Let a Full Check run on a phone hotspot or in Low Data Mode.
    var checkOnMetered: Bool { didSet { d.set(checkOnMetered, forKey: "checkOnMetered") } }

    // Auto upload of Finder changes. Changing the schedule restarts it from its next time, and
    // changing the wait after changes starts the wait again.
    var autoUploadWhen: AutoUploadWhen { didSet { d.set(autoUploadWhen.rawValue, forKey: "autoUploadWhen"); scheduleChanged() } }
    /// Minutes after the last change.
    var autoUploadWait: Int { didSet { d.set(autoUploadWait, forKey: "autoUploadWait"); scheduleChanged() } }
    var autoUploadEnabled: Bool { didSet { d.set(autoUploadEnabled, forKey: "autoUploadEnabled"); scheduleChanged() } }
    var autoUploadChoice: AutoUploadSchedule.Choice {
        didSet {
            d.set(autoUploadChoice.every, forKey: "autoUploadEvery")
            d.set(autoUploadChoice.unit.rawValue, forKey: "autoUploadUnit")
            scheduleChanged()
        }
    }
    /// The start time as minutes after midnight (local).
    var autoUploadStart: Int { didSet { d.set(autoUploadStart, forKey: "autoUploadStart"); scheduleChanged() } }
    /// Also upload on a phone hotspot or in Low Data Mode.
    var autoUploadOnMetered: Bool { didSet { d.set(autoUploadOnMetered, forKey: "autoUploadOnMetered") } }
    /// Ask first when an upload would delete or replace more files than this (nil = never).
    var autoUploadAskAbove: Int? { didSet { d.set(autoUploadAskAbove ?? 0, forKey: "autoUploadAskAbove") } }
    /// When the schedule was last changed, and the day multi-day steps count from.
    private(set) var autoUploadConfiguredAt: Date
    /// The last time an upload time was dealt with: uploaded, nothing to upload, or held.
    var autoUploadHandledThrough: Date? {
        didSet { d.set(autoUploadHandledThrough?.timeIntervalSince1970 ?? 0, forKey: "autoUploadHandledThrough") }
    }
    /// Nothing uploads by itself before this time (nil = no break; `.distantFuture` = until the
    /// person resumes).
    var autoUploadsPausedUntil: Date? {
        didSet { d.set(autoUploadsPausedUntil?.timeIntervalSince1970 ?? 0, forKey: "autoUploadsPausedUntil") }
    }
    /// When an automatic upload last finished with everything in the vault.
    var lastAutoUpload: Date? {
        didSet { d.set(lastAutoUpload?.timeIntervalSince1970 ?? 0, forKey: "lastAutoUpload") }
    }
    /// When one was last tried, and why it did not finish (nil if it did, or while it runs).
    var lastAutoTry: Date? {
        didSet { d.set(lastAutoTry?.timeIntervalSince1970 ?? 0, forKey: "lastAutoTry") }
    }
    var lastAutoProblem: String? { didSet { d.set(lastAutoProblem, forKey: "lastAutoProblem") } }

    var autoUpload: AutoUploadSchedule {
        AutoUploadSchedule(enabled: autoUploadEnabled, every: autoUploadChoice.every, unit: autoUploadChoice.unit,
                           hour: autoUploadStart / 60, minute: autoUploadStart % 60,
                           anchorDay: autoUploadConfiguredAt)
    }

    @ObservationIgnored var onScheduleChange: @MainActor () -> Void = {}

    private func scheduleChanged() {
        autoUploadConfiguredAt = Date()
        d.set(autoUploadConfiguredAt.timeIntervalSince1970, forKey: "autoUploadConfiguredAt")
        onScheduleChange()
    }

    /// "every day at 12:00 PM", "10 minutes after the last change".
    var autoUploadText: String {
        guard autoUploadEnabled, autoUploadWhen == .changes else { return autoUpload.summary() }
        return "\(AutoLockPolicy.label(autoUploadWait)) after the last change"
    }

    private static func date(_ t: Double) -> Date? { t > 0 ? Date(timeIntervalSince1970: t) : nil }

    init(defaults: UserDefaults = .standard) {
        d = defaults
        d.register(defaults: ["autoLockMinutes": 60, "autoLockNotice": true, "lockOnSleep": true, "slowMode": false,
                              "ssdCache": Double(10 << 30), "ramCache": Double(1 << 30),
                              "zipFolders": true, "autoUploadEnabled": true, "autoUploadEvery": 1,
                              "autoUploadUnit": "days", "autoUploadStart": 12 * 60, "autoUploadAskAbove": 50,
                              "autoUploadWait": 10])
        let m = d.integer(forKey: "autoLockMinutes")
        autoLockMinutes = m == 0 ? nil : m
        autoLockNotice = d.bool(forKey: "autoLockNotice")
        askedAboutLogin = d.bool(forKey: "askedAboutLogin")
        askedAboutNotifications = d.bool(forKey: "askedAboutNotifications")
        tls12NoteHidden = d.bool(forKey: "tls12NoteHidden")
        // `lockOnSleep` is the setting before there were three choices.
        onSleep = SleepLock(rawValue: d.string(forKey: "onSleep") ?? "")
            ?? (d.bool(forKey: "lockOnSleep") ? .afterJob : .never)
        // `slowMode` is the setting before the three modes existed.
        internetMode = InternetMode(rawValue: d.string(forKey: "internetMode") ?? "")
            ?? (d.bool(forKey: "slowMode") ? .slow : .normal)
        ssdCache = UInt64(d.double(forKey: "ssdCache"))
        ramCache = UInt64(d.double(forKey: "ramCache"))
        zipFolders = d.bool(forKey: "zipFolders")
        selectedVault = d.string(forKey: "selectedVault")
        checkOnMetered = d.bool(forKey: "checkOnMetered")
        autoUploadEnabled = d.bool(forKey: "autoUploadEnabled")
        autoUploadWhen = AutoUploadWhen(rawValue: d.string(forKey: "autoUploadWhen") ?? "") ?? .times
        autoUploadWait = max(1, d.integer(forKey: "autoUploadWait"))
        autoUploadChoice = AutoUploadSchedule.Choice(
            every: max(1, d.integer(forKey: "autoUploadEvery")),
            unit: AutoUploadSchedule.Unit(rawValue: d.string(forKey: "autoUploadUnit") ?? "") ?? .days)
        autoUploadStart = min(max(d.integer(forKey: "autoUploadStart"), 0), 24 * 60 - 1)
        autoUploadOnMetered = d.bool(forKey: "autoUploadOnMetered")
        let ask = d.integer(forKey: "autoUploadAskAbove")
        autoUploadAskAbove = ask == 0 ? nil : ask
        // First run: the schedule starts now, so the first upload is at its next time.
        if let c = Self.date(d.double(forKey: "autoUploadConfiguredAt")) {
            autoUploadConfiguredAt = c
        } else {
            autoUploadConfiguredAt = Date()
            d.set(autoUploadConfiguredAt.timeIntervalSince1970, forKey: "autoUploadConfiguredAt")
        }
        autoUploadHandledThrough = Self.date(d.double(forKey: "autoUploadHandledThrough"))
        autoUploadsPausedUntil = Self.date(d.double(forKey: "autoUploadsPausedUntil"))
        lastAutoUpload = Self.date(d.double(forKey: "lastAutoUpload"))
        lastAutoTry = Self.date(d.double(forKey: "lastAutoTry"))
        lastAutoProblem = d.string(forKey: "lastAutoProblem")
    }

    /// Where the vault appears in Finder (`$LOCKTIGHT_MOUNTPOINT` overrides it for tests).
    var mountURL: URL {
        if let p = ProcessInfo.processInfo.environment["LOCKTIGHT_MOUNTPOINT"] {
            return URL(fileURLWithPath: p)
        }
        return FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("LockTight")
    }

    var mountOptions: MountOptions {
        MountOptions(mode: internetMode, ssdCache: CacheChoices.cliSize(ssdCache),
                     ramCache: CacheChoices.cliSize(ramCache), zipFolders: zipFolders,
                     nobrowse: ProcessInfo.processInfo.environment["LOCKTIGHT_NOBROWSE"] == "1")
    }
}

struct Banner: Equatable, Identifiable {
    let id = UUID()
    var text: String
    var isError: Bool
}

/// The sidebar's groups, in order.
enum SidebarGroup: String, CaseIterable, Identifiable {
    case files = "Files"
    case health = "Health"
    case protection = "Protection"

    var id: String { rawValue }
    var sections: [Section] { Section.allCases.filter { $0.group == self } }
}

enum Section: String, CaseIterable, Identifiable {
    case overview = "Overview"
    case changes = "Finder Changes"
    case upload = "Upload"
    case offline = "Offline Files"
    case sharing = "Local Sharing"
    case speed = "Internet Speed"
    case deleted = "Recently Deleted"
    case check = "Check & Repair"
    case cleanup = "Clean Up"
    case backups = "Backups"
    case security = "Account & Security"
    case inspect = "What Google Sees"

    var id: String { rawValue }

    var group: SidebarGroup {
        switch self {
        case .overview, .changes, .upload, .offline, .sharing, .speed, .deleted: return .files
        case .check, .cleanup: return .health
        case .backups, .security, .inspect: return .protection
        }
    }

    var symbol: String {
        switch self {
        case .overview: return "lock.shield.fill"
        case .changes: return "arrow.up.doc.fill"
        case .upload: return "square.and.arrow.up.fill"
        case .offline: return "pin.fill"
        case .sharing: return "antenna.radiowaves.left.and.right"
        case .speed: return "speedometer"
        case .deleted: return "trash.fill"
        case .check: return "checkmark.seal.fill"
        case .cleanup: return "sparkles"
        case .backups: return "clock.arrow.circlepath"
        case .security: return "key.fill"
        case .inspect: return "eye.fill"
        }
    }

    var tint: Tint {
        switch self {
        case .overview: return .sky
        case .changes: return .lavender
        case .upload: return .mint
        case .offline: return .peach
        case .sharing: return .butter
        case .speed: return .sky
        case .deleted: return .rose
        case .check: return .mint
        case .cleanup: return .butter
        case .backups: return .lavender
        case .security: return .slate
        case .inspect: return .peach
        }
    }
}

/// The app's state: which vault, whether it's unlocked, and the mount's live status.
@MainActor @Observable
final class AppModel {
    enum Phase: Equatable {
        case starting
        /// The `locktight` tool is not in the app bundle.
        case noCLI
        /// No vault on this Mac yet.
        case setup
        case locked
        case unlocking
        case unlocked
        case locking
    }

    let settings: AppSettings
    let backups: BackupModel
    let login: LoginItem
    /// Folders of the open vault for other devices in the local network.
    let sharing = SharingModel()
    var phase: Phase = .starting
    var vaults: [VaultEntry] = []
    var status: MountStatus?
    /// Since the vault gave no answer. Nil: it answered the last time.
    @ObservationIgnored private var silent: AwakeStopwatch?
    /// The storage overview (room left on Drive, the vault's size, the last check). Refreshed
    /// on unlock, after uploads and repairs, and every 15 minutes.
    var storage: StorageReply?
    var storageUpdated: Date?
    var storageLoading = false
    var mountpoint: String?
    /// When the time of the automatic lock began: at the unlock, or when it was put off.
    var unlockedAt: Date? {
        didSet {
            open = unlockedAt.map { Stopwatch(ago: max(0, -$0.timeIntervalSinceNow)) }
            lockStep = .open
            uploadedForLock = false
        }
    }
    @ObservationIgnored private var open: Stopwatch?
    /// For the self-tests: what the vault says about the use of the folder.
    @ObservationIgnored var pretendUse: FolderUse?
    /// What the timer of the automatic lock says.
    var lockStep = AutoLockPolicy.Step.open {
        didSet {
            if lockStep == .open { Notifier.withdraw(.lockSoon) }
        }
    }
    var banner: Banner?
    var section: Section = .overview
    /// Why Touch ID can't be used, or nil if it can.
    var touchIDUnavailable: String?
    /// Lock as soon as the running job ends (asked for while it ran).
    var lockWhenIdle = false
    /// The vault was asked to lock, but its process still runs, so the keys may still be in memory.
    /// Shown instead of "locked". LockTight keeps trying.
    var lockProblem: String?
    /// How long macOS waits with sleeping while the vault locks.
    @ObservationIgnored var sleepLockLimit: TimeInterval = 15
    /// A Touch ID unlock is waiting for the fingerprint.
    var awaitingTouchID = false
    var now = Date()
    var network = NetworkState()
    /// A Full Check is held back or paused until this Mac is on an ordinary network.
    var checkWaitsForNetwork = false
    /// Why a due auto upload hasn't run yet (locked, offline, hotspot, needs review), or nil.
    var autoUploadWaiting: String?
    /// Finder changes the auto upload left for review (they'd delete or replace many files).
    var autoUploadHeld = false
    /// What waits in the open vault's folder and since when, for uploads that go by changes.
    private var watch = ChangeWatch()
    @ObservationIgnored private let uptime = Stopwatch()
    /// For the self-tests: so many seconds later.
    @ObservationIgnored var pretendLater: TimeInterval = 0
    private var uploadClock: TimeInterval { uptime.elapsed + pretendLater }

    @ObservationIgnored private(set) var cli: CLI?
    @ObservationIgnored private(set) var daemon: MountDaemon?
    @ObservationIgnored private var socketPath: String?
    @ObservationIgnored private var ownsMount = false
    /// The process of a vault that Terminal opened.
    @ObservationIgnored private var attachedProcess: VaultProcess?
    /// Where the vault's process said it had to leave the volume behind.
    @ObservationIgnored private var volumeLeft: String?
    @ObservationIgnored private var retryingLock = false
    @ObservationIgnored private var kitAsked = false
    @ObservationIgnored private var pollTask: Task<Void, Never>?
    @ObservationIgnored private var clockTask: Task<Void, Never>?
    @ObservationIgnored private var lastJobSeen: Int64?
    /// The storage warning level already notified this session ("low", "critical").
    @ObservationIgnored private var storageWarned: String?
    @ObservationIgnored private var lockWaiters: [CheckedContinuation<Void, Never>] = []
    @ObservationIgnored private var sleepObserver: NSObjectProtocol?
    @ObservationIgnored private var wakeObserver: NSObjectProtocol?
    @ObservationIgnored private var networkWatcher: NetworkWatcher?
    /// How the last Full Check was started from the app (sample, speed limit), to continue it.
    @ObservationIgnored private var checkOptions: (sample: Double?, maxRate: UInt64?) = (nil, nil)
    @ObservationIgnored private var pausedByNetwork = false
    /// Google no longer accepts this Mac's sign-in. Every page and the menu then show a card with
    /// the button that fixes it, and nothing uploads by itself until it is fixed.
    var googleSignedOut = false
    /// The browser sign-in under way.
    var signInTask: CLITask?
    @ObservationIgnored private var signedInAt: Date?
    @ObservationIgnored private var signInChecked: Date?
    @ObservationIgnored private var autoUploading = false
    @ObservationIgnored private var autoUploadAttempt: Date?
    /// The running commit was started by the schedule.
    @ObservationIgnored private var autoCommitRunning = false
    /// Why the last scheduled upload failed. It is tried again every 15 minutes.
    @ObservationIgnored private var autoUploadFailure: String?
    @ObservationIgnored private var autoUploadFailureNotified: String?
    /// When the person was last told that changes wait for them. A day later they are told again.
    @ObservationIgnored private var autoUploadHeldNotified: Stopwatch?
    /// The automatic lock has already let the waiting changes go up first.
    @ObservationIgnored private var uploadedForLock = false
    /// Holds off the sleep of an idle Mac while other devices use the vault.
    @ObservationIgnored private var awake: NSObjectProtocol?

    init(settings: AppSettings? = nil) {
        self.settings = settings ?? AppSettings()
        backups = BackupModel()
        login = LoginItem()
        self.settings.onScheduleChange = { [weak self] in self?.restartWatch() }
    }

    /// A model frozen in one state, for screenshots of the views.
    init(preview phase: Phase, backups: BackupModel? = nil, login: LoginItem? = nil) {
        settings = AppSettings(defaults: UserDefaults(suiteName: "locktight-preview") ?? .standard)
        self.backups = backups ?? BackupModel(preview: nil, sets: [])
        self.login = login ?? LoginItem(pretend: .on)
        self.phase = phase
    }

    // MARK: Derived state

    var vault: VaultEntry? {
        vaults.first { $0.id == settings.selectedVault } ?? vaults.first { $0.isDefault } ?? vaults.first
    }

    /// Goes up when the main window should open by itself: on the first start, and when LockTight is
    /// opened again while it runs. The menu bar icon opens it (`MenuBarIcon`).
    private(set) var windowRequests = 0
    func requestWindow() { windowRequests += 1 }

    /// The setup pages are open to create or recover one more vault, while the others are locked.
    var addingVault = false
    /// Its passphrase was forgotten. The setup pages set a new one with the recovery words.
    var forgotten: VaultEntry?

    var control: ControlClient? { socketPath.map(ControlClient.init) }
    var job: JobView? { status?.job }
    var jobRunning: Bool { status?.job != nil }

    /// The app's own files (the sealed Touch ID key), next to the CLI's data.
    var appFolder: URL {
        let base: URL
        if let h = ProcessInfo.processInfo.environment["LOCKTIGHT_HOME"] {
            base = URL(fileURLWithPath: h)
        } else {
            base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
                .appendingPathComponent("LockTight")
        }
        return base.appendingPathComponent("app")
    }

    var quickStore: QuickUnlockStore { QuickUnlockStore(folder: appFolder) }

    var touchIDEnabled: Bool {
        guard let v = vault else { return false }
        return v.quickUnlock && quickStore.exists(vaultId: v.id)
    }

    var autoLock: AutoLockPolicy { AutoLockPolicy(minutes: settings.autoLockMinutes) }

    var autoLockDeadline: Date? { unlockedAt.flatMap { autoLock.deadline(unlockedAt: $0) } }

    /// An app copies files in the LockTight folder right now. Somebody who locks or quits then
    /// would cut it off.
    var copying: Bool { status?.inUse?.copying(within: FolderUse.quietByHand) ?? false }

    /// This Mac shows no notifications of LockTight.
    var notificationsOff = false

    func checkNotifications() async {
        let off = await Notifier.areOff()
        if notificationsOff != off { notificationsOff = off }
    }

    /// Next to the icon in the menu bar: how long until the lock. A notification can be missed, or
    /// they are turned off.
    var menuText: String? {
        guard lockStep == .soon, settings.autoLockNotice, let d = autoLockDeadline else { return nil }
        return "\(max(1, Int((d.timeIntervalSince(now) / 60).rounded(.up)))) min"
    }

    var menuSymbol: String {
        switch phase {
        case .unlocked: return "lock.open.fill"
        case .locking where lockProblem != nil: return "lock.trianglebadge.exclamationmark"
        case .unlocking, .locking: return "lock.rotation"
        default: return "lock.fill"
        }
    }

    /// Show a banner. Information closes itself after 8 seconds; errors stay until closed.
    func show(_ text: String, error: Bool = false) {
        let b = Banner(text: text, isError: error)
        banner = b
        guard !error else { return }
        Task { [weak self] in
            try? await Task.sleep(nanoseconds: 8_000_000_000)
            if self?.banner?.id == b.id { self?.banner = nil }
        }
    }

    func show(_ error: Error) {
        if case LTError.signedOut = error {
            // The sign-in card says it, with the button that fixes it.
            noteSignedOut()
            return
        }
        show(error.localizedDescription, error: true)
    }

    /// Say that recovery words are confirmed, and what became of earlier ones. If that is not
    /// known, the banner stays until it is closed.
    func show(_ r: KitConfirmation, _ text: String) {
        show([text, r.aboutEarlierWords].compactMap { $0 }.joined(separator: " "), error: !r.onlyTheseWords)
    }

    // MARK: Google sign-in

    /// Something on this Mac keeps its files in Google Drive.
    var usesDrive: Bool {
        vaults.contains { $0.backend == "drive" } || backups.status?.isDriveTarget == true
    }

    func noteSignedOut() {
        guard !googleSignedOut else { return }
        // A command that started before the new sign-in may still report the old one.
        if let a = signedInAt?.age(), a < 60 { return }
        googleSignedOut = true
        Notifier.post("Sign in with Google again",
                      "Google signed LockTight out. Open LockTight and choose Sign In with Google. Uploads wait until then.")
    }

    /// Ask Google whether the sign-in still works, so an expired one shows up before the next
    /// upload needs it. While a vault is open the mount notices by itself.
    private func checkSignIn() async {
        guard let cli, usesDrive, signInTask == nil, phase == .locked || phase == .setup else { return }
        // While signed out it looks more often, in case someone signed in from Terminal.
        if let a = signInChecked?.age(), a < (googleSignedOut ? 300 : 6 * 3600) { return }
        signInChecked = Date()
        guard let s = try? await cli.json(DriveStatus.self, ["drive", "status", "--verify"]), s.configured,
              s.kept == nil else { return }
        if s.signedIn { googleSignedOut = false } else { noteSignedOut() }
    }

    /// Sign in through the browser. `sameAccount` refuses any other Google account than the one
    /// this Mac uses for LockTight, so a wrong choice in the browser changes nothing.
    func signInWithGoogle(sameAccount: Bool = true) {
        guard let cli, signInTask == nil else { return }
        let t = CLITask(cli: cli, args: ["drive", "login"] + (sameAccount ? ["--same-account"] : []))
        signInTask = t
        Task {
            do {
                let r = try await t.run()
                if r.status == 0 {
                    signedInAgain()
                } else if !t.cancelled {
                    show(r.errorMessage, error: true)
                }
            } catch {
                show(error)
            }
            signInTask = nil
        }
    }

    /// Carry on with everything the lost sign-in held up.
    private func signedInAgain() {
        let wasOut = googleSignedOut
        signedInAt = Date()
        signInChecked = Date()
        googleSignedOut = false
        autoUploadAttempt = nil
        watch.mended()
        now = Date()
        show(wasOut ? "Signed in with Google. Anything that waited continues now." : "Signed in with Google.")
        maybeAutoUpload()
        Task {
            // The first request with the new sign-in; an upload that waits finds it by itself.
            await refreshStorage()
            await backups.retryAfterSignIn()
        }
    }

    // MARK: Start

    func start() async {
        CLI.ignoreSigpipe()
        Notifier.begin(open: { [weak self] in self?.requestWindow() },
                       stayUnlocked: { [weak self] in self?.stayUnlocked() })
        guard let bin = CLI.locate() else {
            phase = .noCLI
            requestWindow()
            return
        }
        cli = CLI(binary: bin)
        backups.attach(cli: CLI(binary: bin), network: { [weak self] in self?.network ?? NetworkState() },
                       autoPaused: { [weak self] in self?.autoUploadsPaused ?? false },
                       signedOut: { [weak self] in self?.googleSignedOut ?? false },
                       noteSignedOut: { [weak self] in self?.noteSignedOut() })
        touchIDUnavailable = Biometry.unavailableReason()
        sleepObserver = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.willSleepNotification, object: nil, queue: .main
        ) { [weak self] _ in
            // At once, on the main thread: macOS waits with sleeping until this returns.
            MainActor.assumeIsolated { self?.macWillSleep() }
        }
        wakeObserver = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.didWakeNotification, object: nil, queue: .main
        ) { [weak self] _ in
            Task { @MainActor in
                await self?.continueSharingAfterSleep()
                await self?.retryLock()
            }
        }
        let watcher = NetworkWatcher { [weak self] state in
            Task { @MainActor in self?.networkChanged(state) }
        }
        watcher.start()
        networkWatcher = watcher
        clockTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 10_000_000_000)
                self?.tick()
            }
        }
        await refreshVaults()
        problemLog.begin("\(AppVersion.full), macOS \(ProcessInfo.processInfo.operatingSystemVersionString)")
        // A menu bar icon alone is easy to miss after installing.
        if phase == .setup { requestWindow() }
        await checkSignIn()
    }

    func refreshVaults() async {
        guard let cli else { return }
        do {
            vaults = try await cli.json(VaultsReply.self, ["vaults"]).vaults
        } catch {
            show(error)
        }
        guard phase != .unlocked, phase != .unlocking, phase != .locking else { return }
        if vaults.isEmpty {
            phase = .setup
        } else if let m = vault?.mounted {
            attach(m)
        } else {
            phase = .locked
        }
    }

    /// A mount started outside the app (`locktight mount` in Terminal): show it as unlocked and
    /// lock it through its control socket.
    private func attach(_ m: MountInfo) {
        // It ended since the CLI looked. (While macOS does not say, it counts as running.)
        guard let process = VaultProcess(pid: m.pid) else {
            phase = .locked
            noteVolumeLeft(m.mountpoint)
            return
        }
        ownsMount = false
        attachedProcess = process
        socketPath = m.socket
        mountpoint = m.mountpoint
        unlockedAt = Date()
        phase = .unlocked
        startPolling()
    }

    // MARK: Unlock

    /// Opening this vault stopped with an exit status that has a card on the locked page, and what
    /// LockTight said.
    struct Stopped {
        var vault: String
        var status: Int32
        var said: String
    }

    var stopped: Stopped?

    private func said(_ status: Int32) -> String? {
        guard let s = stopped, s.status == status, s.vault == vault?.id else { return nil }
        return s.said
    }

    /// Drive lost the vault's newest file list.
    var fileListLost: String? { said(CLIResult.fileListLostStatus) }
    /// The folder with the vault's files is not there, such as with its disk.
    var storageGone: String? { said(CLIResult.storageGoneStatus) }
    /// The place is there and has no file of the vault any more.
    var vaultGone: String? { said(CLIResult.vaultGoneStatus) }

    /// What Restore File List would do, from the locked vault.
    func planFileListRestore(secrets: [String: String]) async throws -> CatalogRecoveryPlanReply {
        guard let cli, let v = vault else { throw LTError.invalid("No vault is chosen.") }
        return try await cli.json(CatalogRecoveryPlanReply.self, ["repair", "--catalog-from-mac"],
                                  vault: v.id, secrets: secrets)
    }

    func restoreFileList(token: UInt64, secrets: [String: String]) async throws {
        guard let cli, let v = vault else { return }
        _ = try await cli.json(CatalogRecoveryPlanReply.self,
                               ["repair", "--catalog-from-mac", "--yes", "--token", String(token)],
                               vault: v.id, secrets: secrets)
        stopped = nil
    }

    func unlock(passphrase: String) async {
        guard !passphrase.isEmpty else { return }
        await startMount(secrets: ["PASSPHRASE": passphrase])
    }

    func unlockWithTouchID() async {
        guard let v = vault else { return }
        let store = quickStore
        awaitingTouchID = true
        defer { awaitingTouchID = false }
        do {
            let key = try await Task.detached {
                try store.load(vaultId: v.id, reason: "unlock your LockTight vault")
            }.value
            await startMount(secrets: ["QUICK_KEY": key])
        } catch {
            if isUserCancel(error) { return }
            show("Touch ID unlock didn't work (\(error.localizedDescription)). Unlock with your passphrase; if you changed your fingerprints, turn Touch ID on again in Settings.",
                 error: true)
        }
    }

    private func startMount(secrets: [String: String]) async {
        guard let cli, let v = vault else { return }
        guard daemon == nil, removing == nil else { return }
        phase = .unlocking
        banner = nil
        stopped = nil
        // The daemon reports from a background thread; one main-actor task handles the events,
        // in order.
        let (events, sink) = AsyncStream<MountEvent>.makeStream()
        let d = MountDaemon(cli: cli, vault: v.id, mountpoint: settings.mountURL,
                            options: settings.mountOptions) { ev in
            sink.yield(ev)
            if case .exited = ev { sink.finish() }
        }
        Task { [weak self] in
            for await ev in events {
                self?.handle(ev)
            }
        }
        daemon = d
        ownsMount = true
        do {
            try d.start(secrets: secrets)
        } catch {
            daemon = nil
            phase = .locked
            show(error)
        }
    }

    private func handle(_ ev: MountEvent) {
        switch ev {
        case .mounted(let mp, let socket, _):
            socketPath = socket
            mountpoint = mp
            unlockedAt = Date()
            lastJobSeen = nil
            lockWhenIdle = false
            phase = .unlocked
            Task {
                await Notifier.prepare()
                await checkNotifications()
            }
            startPolling()
            // Another Mac may have renamed the vault.
            Task { await refreshVaults() }
        case .unmountRetry:
            show("Finder or another app is still using files in the vault; closing them.")
        case .error(let e):
            show(e, error: true)
        case .volumeLeft(let at, _):
            volumeLeft = at
        case .unmounted(_, let staged):
            if staged > 0 {
                show("\(staged) Finder change\(staged == 1 ? " is" : "s are") not uploaded yet. They stay on this Mac (not encrypted) and come back when you unlock.")
            }
        case .exited(let status, let message):
            let wasUnlocking = phase == .unlocking
            let wasOpen = phase == .unlocked
            let cutOff = job?.title
            let at = mountpoint ?? volumeLeft
            daemon = nil
            clearUnlocked()
            let before = banner?.id
            defer { noteVolumeLeft(at, after: banner?.id == before ? nil : banner) }
            if status == CLIResult.signedOutStatus {
                noteSignedOut()
            } else if status == MountDaemon.endedToLockStatus {
                if banner == nil {
                    show("The vault did not close in time, so LockTight ended its process to lock it. Finder edits that were not saved yet are kept on this Mac; look at them in Finder Changes after you unlock.", error: true)
                }
            } else if let v = vault, status == CLIResult.fileListLostStatus
                        || wasUnlocking && [CLIResult.storageGoneStatus, CLIResult.vaultGoneStatus].contains(status) {
                stopped = Stopped(vault: v.id, status: status, said: message ?? "")
            } else if status != 0, wasOpen {
                // Nobody asked for it: the process crashed, or was ended from outside.
                let what = [
                    "The vault's process ended unexpectedly, so the vault is locked.",
                    cutOff.map { "This did not finish: \($0). Unlock the vault and start it again." },
                    "What was saved in the vault before is still there, and Finder changes that were not uploaded stay on this Mac.",
                    message,
                ].compactMap { $0 }.joined(separator: " ")
                show(what, error: true)
                Notifier.post("LockTight locked unexpectedly", what, force: true)
            } else if status != 0, let message, wasUnlocking || banner == nil {
                show(message, error: true)
            }
            Task { await refreshVaults() }
        }
    }

    /// Locked means that the process has ended. Whether macOS still lists the volume is another
    /// question, and the answer is shown.
    /// `after`: what was just said about the end of the process, which stays.
    private func noteVolumeLeft(_ at: String?, after: Banner? = nil) {
        defer { volumeLeft = nil }
        guard let at, daemon == nil, phase != .unlocked, VaultVolume.isListed(at: at) != false else { return }
        show((after.map { $0.text + " " } ?? "The vault is locked, and its keys are out of memory. ")
            + "macOS still lists its volume at \((at as NSString).abbreviatingWithTildeInPath), without a vault behind it. LockTight removes it the next time you unlock. If a window for it hangs, close the window.", error: true)
    }

    private func clearUnlocked() {
        pollTask?.cancel()
        pollTask = nil
        socketPath = nil
        mountpoint = nil
        status = nil
        silent = nil
        storage = nil
        storageUpdated = nil
        storageWarned = nil
        unlockedAt = nil
        forgetSharing()
        lockWhenIdle = false
        ownsMount = false
        attachedProcess = nil
        if lockProblem != nil {
            lockProblem = nil
            show("The vault is locked now. It locked later than asked: if the Mac slept in between, the vault's keys were in memory while it slept.", error: true)
        }
        // New words for an open vault are confirmed through it.
        if let r = resumedSetup, r.passphrase == nil { resumedSetup = nil }
        kitAsked = false
        checkWaitsForNetwork = false
        pausedByNetwork = false
        // An upload that locking cut off is still due.
        if autoCommitRunning { settings.lastAutoProblem = "LockTight locked while it ran" }
        autoCommitRunning = false
        watch = ChangeWatch()
        phase = vaults.isEmpty ? .setup : .locked
        for w in lockWaiters { w.resume() }
        lockWaiters.removeAll()
    }

    // MARK: Lock

    /// Lock now, or (if a job runs) as soon as it ends.
    func lock() async {
        guard phase == .unlocked else { return }
        if let j = job {
            lockWhenIdle = true
            switch j.transferState {
            case .paused, .pausing:
                show("An upload is paused, so LockTight stays unlocked. Resume it and LockTight locks when it finishes, or stop it to lock now.")
            default:
                show("LockTight will lock when the \(j.title.lowercased()) finishes. Locking now would stop it.")
            }
            return
        }
        if copying {
            lockWhenIdle = true
            show("An app is copying files in the LockTight folder, so LockTight locks when that is done. Lock Now cuts it off.")
            return
        }
        await lockNow()
    }

    /// The time of the automatic lock starts again. Whoever sits here with the vault open can also
    /// choose a longer time in Settings, so this takes no passphrase either.
    func stayUnlocked() {
        guard phase == .unlocked else { return }
        unlockedAt = Date()
        lockWhenIdle = false
    }

    /// Lock even if a job is running (quitting).
    func lockNow() async {
        guard phase == .unlocked || phase == .locking else { return }
        phase = .locking
        if ownsMount, let d = daemon {
            d.closeStdin()
            // The daemon forces the unmount after a short wait; end it if it hangs anyway.
            let watchdog = Task {
                try? await Task.sleep(nanoseconds: 30_000_000_000)
                if !Task.isCancelled { d.endNow() }
            }
            await withCheckedContinuation { lockWaiters.append($0) }
            watchdog.cancel()
        } else if let p = attachedProcess {
            if let c = control {
                do {
                    try await c.send(.unmount(), timeout: 60)
                } catch {
                    // Refused (a file is open there, or a job runs)? Then it still answers.
                    if p.state != .ended, (try? await c.send(.status, timeout: 5)) != nil {
                        phase = .unlocked
                        show(error)
                        return
                    }
                }
            }
            // The answer comes before the process ends, and the keys are gone only with it.
            if await Task.detached(operation: { p.waitForEnd(15) }).value {
                await attachedEnded()
            } else {
                lockProblem = AppModel.notConfirmed
            }
        } else {
            clearUnlocked()
        }
    }

    /// The process of a vault that LockTight did not open itself has certainly ended.
    private func attachedEnded() async {
        let at = mountpoint
        clearUnlocked()
        await refreshVaults()
        noteVolumeLeft(at)
    }

    private static let notConfirmed = "LockTight asked the vault to lock, but could not confirm that its process has ended, so the vault's keys may still be in this Mac's memory. LockTight keeps trying. To be sure, restart this Mac."

    /// Before quitting: whether a job would be stopped.
    var quitWouldStopJob: Bool { phase == .unlocked && ownsMount && jobRunning }

    /// Before quitting: whether an app would be cut off in the middle of a copy.
    var quitWouldCutOffCopy: Bool { phase == .unlocked && ownsMount && copying }

    func cancelLockWhenIdle() {
        lockWhenIdle = false
        banner = nil
    }

    func macWillSleep() {
        // A vault that is just being unlocked has the passphrase, and soon the keys.
        guard phase == .unlocked || (phase == .unlocking && daemon != nil) else { return }
        switch settings.onSleep.action(busy: jobRunning || copying) {
        case .nothing: break
        case .lockWhenIdle: lockWhenIdle = true
        case .lock: lockBeforeSleep()
        }
        endSharingBeforeSleep()
    }

    /// macOS does not let this Mac fall asleep by itself while this is on. Closing the lid and the
    /// Apple menu still work.
    func keepAwake(_ on: Bool) {
        guard on != (awake != nil) else { return }
        if let a = awake {
            ProcessInfo.processInfo.endActivity(a)
            awake = nil
        } else {
            awake = ProcessInfo.processInfo.beginActivity(options: .idleSystemSleepDisabled,
                                                          reason: "Other devices use folders of the open vault")
        }
    }

    var isKeptAwake: Bool { awake != nil }

    /// Blocks the main thread, and macOS waits for it, until the vault's process has ended. That
    /// takes a second or two. Only its end counts: "locked" is never shown on a promise.
    private func lockBeforeSleep() {
        phase = .locking
        if ownsMount, let d = daemon {
            // Its end arrives as an event, which shows the vault as locked.
            if !d.lockAtOnce(socketPath: socketPath, within: sleepLockLimit) {
                lockProblem = AppModel.notConfirmed
            }
        } else if let p = attachedProcess, !VaultLock.atOnce(socketPath: socketPath, process: p, within: sleepLockLimit) {
            lockProblem = AppModel.notConfirmed
        } else {
            Task { await attachedEnded() }
        }
    }

    /// After waking up, and every 10 seconds: a lock that was not confirmed is tried again.
    func retryLock() async {
        guard phase == .locking, lockProblem != nil, !retryingLock else { return }
        retryingLock = true
        defer { retryingLock = false }
        let (socket, d, p, limit) = (socketPath, ownsMount ? daemon : nil, attachedProcess, sleepLockLimit)
        let gone = await Task.detached {
            if let d { return d.lockAtOnce(socketPath: socket, within: limit) }
            return p.map { VaultLock.atOnce(socketPath: socket, process: $0, within: limit) } ?? true
        }.value
        guard gone, d == nil, phase == .locking else { return }
        await attachedEnded()
    }

    /// Every 10 s, and after each status poll: the auto upload, the sign-in, and a lock that was
    /// not confirmed.
    private func tick() {
        now = Date()
        if let t = settings.autoUploadsPausedUntil, AutoUploadPause.isOver(t, now: now) { resumeAutoUploads() }
        maybeAutoUpload()
        Task { await checkSignIn() }
        if lockProblem != nil { Task { await retryLock() } }
    }

    /// The automatic lock, and a lock that waited for something. Only right after the vault was
    /// asked: a copy may have begun since the answer before.
    private func checkLock() {
        guard phase == .unlocked, let open else { return }
        let quiet = silent?.elapsed ?? 0
        let busy = jobRunning && quiet < AutoLockPolicy.longestSilence
        let use = status?.inUse?.later(by: quiet)
        if lockWhenIdle && !busy && use?.copying(within: FolderUse.quietByHand) != true {
            Task { await lockNow() }
            return
        }
        let step = autoLock.step(openFor: open.elapsed, jobRunning: jobRunning, use: status?.inUse, silentFor: quiet)
        guard step != lockStep || step == .lock else { return }
        let before = lockStep
        lockStep = step
        if step == .lock, !uploadsFirst() { Task { await lockNow() } }
        if step == .soon, before == .open, settings.autoLockNotice { tellAboutLock() }
    }

    private func tellAboutLock() {
        let first = jobRunning ? "What LockTight does now finishes first. " : ""
        Notifier.post("LockTight locks in \(Int(AutoLockPolicy.notice / 60)) minutes",
                      "\(first)Save what you have open in the LockTight folder, or stay unlocked \(autoLock.another).",
                      force: true, kind: .lockSoon)
    }

    /// Changes that had their wait before them would stay on this Mac, not encrypted, until the next
    /// unlock. The automatic lock lets them go up first, if they can now. There is one try: a vault
    /// must not stay open because an upload does not work.
    private func uploadsFirst() -> Bool {
        if autoUploading { return true }
        guard settings.autoUploadWhen == .changes, settings.autoUploadEnabled, !autoUploadsPaused, !googleSignedOut,
              !uploadedForLock, watch.isWaiting, uploadDecision == .run else { return false }
        uploadedForLock = true
        Task { await autoUploadNow() }
        return true
    }

    // MARK: Auto upload

    /// The next automatic upload, if auto upload is on. For one that goes by changes: if nothing
    /// changes until then. Nil if nothing waits.
    var nextAutoUpload: Date? {
        guard settings.autoUploadEnabled else { return nil }
        switch settings.autoUploadWhen {
        case .times: return settings.autoUpload.nextSlot(after: now)
        case .changes: return watch.due(wait: wait).map { now.addingTimeInterval(max(0, $0 - uploadClock)) }
        }
    }

    private var wait: TimeInterval { TimeInterval(settings.autoUploadWait * 60) }

    private func restartWatch() { watch.restart(at: uploadClock) }

    /// For the pictures: three changes wait, and the last one came so long ago.
    func pretendChanges(ago: TimeInterval) {
        watch = ChangeWatch()
        watch.saw(items: 0, bytes: 0, lastChange: 0, at: uploadClock - ago)
        watch.saw(items: 3, bytes: 1, lastChange: 3, at: uploadClock - ago)
    }

    /// Whether an upload time has passed that is still waiting to run. For uploads that go by
    /// changes: whether one is tried again.
    var autoUploadDue: Bool {
        guard settings.autoUploadWhen == .times else { return settings.autoUploadEnabled && watch.triesAgain }
        return settings.autoUpload.isDue(handledThrough: settings.autoUploadHandledThrough,
                                         configuredAt: settings.autoUploadConfiguredAt,
                                         lastAttempt: nil, now: now)
    }

    /// Whether to begin one now.
    private var autoUploadBegins: Bool {
        guard settings.autoUploadWhen == .times else { return watch.due(wait: wait).map { $0 <= uploadClock } ?? false }
        return settings.autoUpload.isDue(handledThrough: settings.autoUploadHandledThrough,
                                         configuredAt: settings.autoUploadConfiguredAt,
                                         lastAttempt: autoUploadAttempt, now: now)
    }

    /// One line for the menu, Overview and Finder Changes: when the changes upload by themselves.
    var autoUploadLine: String {
        guard settings.autoUploadEnabled else { return "Auto upload is off." }
        if let t = autoUploadPauseText { return "Automatic uploads are paused \(t)." }
        if let w = autoUploadWaiting { return "Auto upload waits: \(w)." }
        if status?.needsKit == true { return "Auto upload waits until you have entered your recovery words." }
        guard let n = nextAutoUpload else { return "Uploads automatically \(afterNextChange ?? settings.autoUploadText)." }
        let when = AutoUploadSchedule.whenText(n, now: now)
        return "Uploads automatically \(when)\(settings.autoUploadWhen == .changes ? ", if nothing changes until then" : "")."
    }

    /// "10 minutes after the next change".
    private var afterNextChange: String? {
        settings.autoUploadWhen == .changes ? "\(AutoLockPolicy.label(settings.autoUploadWait)) after the next change" : nil
    }

    /// For Settings: when the next automatic upload is.
    var nextAutoUploadText: String {
        if autoUploadsPaused { return "After the pause" }
        if settings.autoUploadWhen == .changes, autoUploadWaiting != nil { return "At the next chance" }
        return nextAutoUpload.map { AutoUploadSchedule.whenText($0, now: now) } ?? afterNextChange ?? "—"
    }

    // MARK: A break in automatic uploads

    /// Whether the person paused automatic uploads and scheduled backups.
    var autoUploadsPaused: Bool { settings.autoUploadsPausedUntil.map { !AutoUploadPause.isOver($0, now: now) } ?? false }

    /// "until tomorrow at 6:00 AM", while they are paused.
    var autoUploadPauseText: String? {
        guard autoUploadsPaused, let t = settings.autoUploadsPausedUntil else { return nil }
        return AutoUploadPause.untilText(t, now: now)
    }

    /// Something on this Mac uploads by itself, so pausing means something.
    var hasAutomaticUploads: Bool { settings.autoUploadEnabled || backups.hasBackup }

    func pauseAutoUploads(_ p: AutoUploadPause) {
        now = Date()
        settings.autoUploadsPausedUntil = p.end(from: now)
        if !autoUploadHeld { autoUploadWaiting = nil }
    }

    func resumeAutoUploads() {
        settings.autoUploadsPausedUntil = nil
        now = Date()
        maybeAutoUpload()
        Task { await backups.maybeRunScheduled() }
    }

    // MARK: Pause, resume and stop the running upload

    func pauseUpload() async { await steer(.uploadPause) }
    func resumeUpload() async { await steer(.uploadResume) }

    /// Stop the running upload; with `pause`, nothing uploads by itself for a while either.
    func stopUpload(pausing pause: AutoUploadPause? = nil) async {
        if let pause { pauseAutoUploads(pause) }
        await steer(.uploadStop)
    }

    private func steer(_ r: ControlRequest) async {
        guard let c = control else { return }
        do { try await c.send(r) } catch { show(error) }
        await poll()
    }

    /// Whether this Mac is ready for an upload.
    private var uploadDecision: AutoUploadPolicy.Decision {
        AutoUploadPolicy.decide(
            unlocked: phase == .unlocked && status != nil, staged: Int(status?.stagedItems ?? 0),
            jobRunning: jobRunning, network: network, allowMetered: settings.autoUploadOnMetered,
            pendingResume: status?.hasPending ?? false, readOnly: status?.readOnly ?? false,
            needsKit: status?.needsKit ?? false)
    }

    /// Run the auto upload if its time has come and this Mac is ready for it.
    private func maybeAutoUpload() {
        // A held upload stops waiting once the changes are uploaded or discarded by hand.
        if phase == .unlocked, let st = status, st.stagedItems == 0 {
            if autoUploadHeld { autoUploadHeld = false }
            autoUploadHeldNotified = nil
        }
        if autoUploadsPaused || autoCommitRunning { return }
        guard settings.autoUploadEnabled, !autoUploading else {
            if !settings.autoUploadEnabled { autoUploadWaiting = nil; autoUploadHeld = false }
            return
        }
        guard autoUploadBegins else {
            // Between two tries the reason of the last failure stays on screen.
            if !autoUploadHeld { autoUploadWaiting = autoUploadDue ? autoUploadFailure : nil }
            return
        }
        if googleSignedOut {
            autoUploadWaiting = "sign in with Google again first"
            return
        }
        autoUploadHeld = false
        switch uploadDecision {
        case .nothingToDo:
            settings.autoUploadHandledThrough = now
            autoUploadWaiting = nil
        case .wait(let why):
            autoUploadWaiting = why
        case .run:
            autoUploadWaiting = nil
            Task { await autoUploadNow() }
        }
    }

    /// Upload the Finder changes now, without the review, unless they'd delete or replace more
    /// files than the user allows without asking: then they wait for a look in Finder Changes.
    private func autoUploadNow() async {
        guard let c = control, !autoUploading else { return }
        autoUploading = true
        defer { autoUploading = false }
        autoUploadAttempt = Date()
        do {
            let plan = try await c.send(.scheduledChanges, as: PlanReply.self, timeout: 120)
            if plan.empty {
                watch.dealt(with: plan.lastChange)
                autoUploadHandled(LeftForLater(beingSaved: plan.beingSaved, waiting: plan.waiting))
                return
            }
            if AutoUploadPolicy.needsReview(plan.changes, askAbove: settings.autoUploadAskAbove) {
                let n = plan.changes.overwritten.count + plan.changes.deleted.count
                settings.autoUploadHandledThrough = Date()
                watch.dealt(with: plan.lastChange)
                autoUploadHeld = true
                autoUploadWaiting = "these changes delete or replace \(n) files, so they wait for you to review them in Finder Changes"
                notifyHeld("Auto upload is waiting for you",
                           "Your Finder changes would delete or replace \(n) files. Review and upload them in LockTight → Finder Changes.")
                return
            }
            // The mount checks the limit again on the exact plan it commits, under the lock.
            // The upload time counts as handled when the upload ends, not when it starts: see
            // `autoCommitEnded`.
            autoCommitRunning = true
            settings.lastAutoTry = Date()
            settings.lastAutoProblem = nil
            try await c.send(.scheduledCommit(maxReplacedOrDeleted: settings.autoUploadAskAbove))
            await poll()
        } catch {
            autoCommitRunning = false
            autoUploadFailed(error.localizedDescription)
        }
    }

    /// With uploads every few minutes the same changes are held again and again. The page and the menu
    /// show that, and once a day is enough for a notification.
    private func notifyHeld(_ title: String, _ body: String) {
        if let s = autoUploadHeldNotified, s.elapsed < 20 * 3600 { return }
        autoUploadHeldNotified = Stopwatch()
        Notifier.post(title, body, force: true)
    }

    /// The automatic upload is done, but for what it left out. Files that were being saved are tried
    /// again within 15 minutes; the others wait for the person.
    private func autoUploadHandled(_ left: LeftForLater) {
        if (left.beingSaved ?? 0) > 0 {
            autoUploadAttempt = Date()
            watch.lookAgain(at: uploadClock, wait: wait)
            autoUploadFailure = "\(LeftOut.summary(left.waiting ?? []) ?? "a file is still being saved"). The next try is within 15 minutes"
            autoUploadWaiting = autoUploadFailure
            return
        }
        settings.autoUploadHandledThrough = Date()
        autoUploadFailure = nil
        autoUploadFailureNotified = nil
        let mine = left.needsPerson
        guard let what = LeftOut.summary(mine) else { return }
        autoUploadHeld = true
        autoUploadWaiting = "\(what). Look at it in Finder Changes, and upload it there"
        notifyHeld("Auto upload left something out",
                   "\(mine.count == 1 ? "One file waits" : "\(mine.count) files wait") for you in LockTight → Finder Changes: \(what).")
    }

    /// Tried again in 15 minutes (or at the next upload time).
    private func autoUploadFailed(_ why: String) {
        autoUploadAttempt = Date()
        watch.failed(at: uploadClock)
        settings.lastAutoTry = Date()
        settings.lastAutoProblem = why
        autoUploadFailure = "the last try failed, and the next is within 15 minutes. \(why)"
        autoUploadWaiting = autoUploadFailure
    }

    /// The upload the schedule started has ended. One that failed stays due, so it is tried
    /// again. One the person stopped is not started again behind their back.
    private func autoCommitEnded(_ j: JobResult) {
        autoCommitRunning = false
        if j.ok {
            settings.lastAutoUpload = Date()
        } else if j.stopped == true {
            settings.lastAutoProblem = "you stopped it"
        }
        if j.ok {
            autoUploadHandled(j.leftForLater)
        } else if j.stopped == true {
            settings.autoUploadHandledThrough = Date()
            autoUploadFailure = nil
            autoUploadFailureNotified = nil
        } else {
            autoUploadFailed(j.message)
        }
    }

    /// An upload of Finder changes has ended, one that the person started too. After one that failed
    /// or was stopped the next does not begin at once behind their back.
    private func uploadLookedAt(_ j: JobResult) {
        if j.ok || j.stopped == true {
            watch.dealt(with: j.ok ? j.lastChange : nil)
        } else {
            watch.failed(at: uploadClock)
        }
    }

    // MARK: Status

    private func startPolling() {
        pollTask?.cancel()
        pollTask = Task { [weak self] in
            while !Task.isCancelled {
                await self?.poll()
                if let self, self.storageUpdated.map({ $0.age().map { $0 > 15 * 60 } ?? true }) ?? !self.storageLoading {
                    Task { await self.refreshStorage() }
                }
                let fast = self?.jobRunning ?? false
                try? await Task.sleep(nanoseconds: fast ? 1_000_000_000 : 2_000_000_000)
            }
        }
    }

    func poll() async {
        guard let c = control, phase == .unlocked else { return }
        do {
            var st = try await c.send(.status, as: MountStatus.self, timeout: 10)
            if let pretendUse { st.inUse = pretendUse }
            let previous = status
            status = st
            // Written back only if it is another one, so that nothing is drawn again for it.
            var seen = watch
            seen.saw(items: st.stagedItems, bytes: st.stagedBytes, lastChange: st.lastChange, at: uploadClock)
            if seen != watch { watch = seen }
            silent = nil
            keepAwake(sharingKeepsAwake)
            if settings.internetMode != st.internetMode { settings.internetMode = st.internetMode }
            if st.signedOutSince != nil || st.job?.needsSignIn == true {
                noteSignedOut()
            } else if googleSignedOut, previous?.signedOutSince != nil {
                // Signed in from Terminal, or by the upload that waited for it.
                googleSignedOut = false
            }
            if let d = st.disk, d.isFull, d.refusedAt != nil, previous?.disk?.refusedAt == nil {
                Notifier.post(d.title, d.advice(staged: st.stagedBytes, items: st.stagedItems), force: true)
            }
            if let n = st.incompleteItems, n > (previous?.incompleteItems ?? 0) {
                Notifier.post(n == 1 ? "A Finder edit is held back" : "\(n) Finder edits are held back",
                              "LockTight does not upload it until you have looked at it. The vault keeps its last version. See LockTight → Finder Changes.",
                              force: true)
            }
            if st.needsKit, !st.readOnly, !kitAsked {
                kitAsked = true
                Notifier.post("LockTight needs your recovery words once",
                              "The vault takes no files from this Mac until you show that you have them. Open LockTight and choose Enter My Words.",
                              force: true)
            }
            if let lj = st.lastJob {
                if let seen = lastJobSeen, seen != lj.finished { announce(lj) }
                lastJobSeen = lj.finished
            } else if lastJobSeen == nil {
                lastJobSeen = 0
            }
            applyNetworkPolicy()
            tick()
            checkLock()
        } catch {
            if !ownsMount {
                // The Terminal mount was unmounted.
                clearUnlocked()
                await refreshVaults()
            } else {
                // It is busy, or it hangs. Then the lock must not wait for it.
                if silent == nil { silent = AwakeStopwatch() }
                checkLock()
            }
        }
    }

    /// Ask the mount for the storage overview. Keeps the last one when the mount is busy or
    /// offline. Notifies once per session when Drive gets low, and again if it gets critical.
    func refreshStorage() async {
        guard let c = control, phase == .unlocked, !storageLoading else { return }
        storageLoading = true
        defer { storageLoading = false }
        do {
            let r = try await c.send(.storage, as: StorageReply.self, timeout: 180)
            storage = r
            storageUpdated = Date()
            if let w = r.warning {
                if storageWarned == nil || (w.isCritical && storageWarned != "critical") {
                    storageWarned = w.level
                    Notifier.post(w.isCritical ? "\(r.space?.service ?? "Storage") is almost full" : "\(r.space?.service ?? "Storage") is getting full",
                                  w.message)
                }
            } else {
                storageWarned = nil
            }
        } catch {
            // Busy with a job, or offline: the next refresh tries again.
            if storageUpdated == nil { storageUpdated = Date().addingTimeInterval(-14 * 60) }
        }
    }

    private func announce(_ j: JobResult) {
        if ["commit", "upload", "repair", "check", "cleanup"].contains(j.kind) {
            Task { await refreshStorage() }
        }
        let automatic = autoCommitRunning && j.kind == "commit"
        if j.kind == "commit" { uploadLookedAt(j) }
        if automatic { autoCommitEnded(j) }
        if j.stopped == true {
            show(j.message)
            return
        }
        guard j.ok else {
            show("\(JobView.title(j.kind)) failed: \(j.message)", error: true)
            // A scheduled upload tries again every 15 minutes: say the same thing only once.
            if !automatic || autoUploadFailureNotified != j.message {
                Notifier.post("\(JobView.title(j.kind)) failed", j.message, force: automatic)
            }
            if automatic { autoUploadFailureNotified = j.message }
            return
        }
        switch j.kind {
        case "check":
            if let d = j.data.decode(CheckJobData.self) {
                if !d.finished && pausedByNetwork {
                    show("Full Check paused: this Mac is on \(network.description). It continues by itself on an ordinary network.")
                } else if !d.finished {
                    show("Full Check paused. Continue it any time from Check & Repair.")
                } else if d.clean {
                    show("Full Check finished: everything is intact.")
                    Notifier.post("Full Check finished", "Everything is intact.")
                } else {
                    section = .check
                    show("Full Check found problems. See Check & Repair.", error: true)
                    Notifier.post("Full Check found problems", "Open LockTight → Check & Repair. Nothing was changed or deleted.")
                }
            }
        case "upload":
            if let d = j.data.decode(UploadJobData.self) {
                var text = "Uploaded \(d.files) file\(d.files == 1 ? "" : "s") (\(Fmt.bytes(d.bytesIn)))."
                let left = d.leftOut ?? []
                if let l = LeftOut.summary(left) { text += " Not uploaded: \(l)." }
                show(text, error: !left.isEmpty)
                Notifier.post(left.isEmpty ? "Upload finished" : "Upload finished, but some files were left out", text)
            }
        case "commit":
            if let d = j.data.decode(CommitJobData.self) {
                show("Finder changes uploaded (\(d.filesUploaded) file\(d.filesUploaded == 1 ? "" : "s")).")
            } else {
                show("Finder changes uploaded.")
            }
            // Uploads after changes come many times a day. Then only a problem is worth a notification.
            if !automatic || settings.autoUploadWhen == .times {
                Notifier.post("Finder changes uploaded", "Your changes are now in the vault.")
            }
        case "repair":
            if j.data.decode(RepairJobData.self)?.failed.isEmpty != false {
                show("Repair finished.")
                Notifier.post("Repair finished", "Damaged blobs were rebuilt and checked.")
            } else {
                section = .check
                show("Repair finished, but not everything could be rebuilt. See Check & Repair.", error: true)
                Notifier.post("Repair finished, but not everything could be rebuilt", "Open LockTight → Check & Repair. Nothing was deleted.")
            }
        case "cleanup":
            if let d = j.data.decode(CleanupJobData.self) {
                var parts: [String] = []
                if d.purged > 0 { parts.append("removed \(d.purged) deleted item\(d.purged == 1 ? "" : "s") for good") }
                if d.blobsDeleted > 0 { parts.append("freed \(d.blobsDeleted) blob\(d.blobsDeleted == 1 ? "" : "s")") }
                if let s = d.straysTrashed, s > 0 { parts.append("moved \(s) stray file\(s == 1 ? "" : "s") to \(trash.name)") }
                if d.blobsWritten > 0 { parts.append("repacked \(Fmt.bytes(d.bytesMoved)) into \(d.blobsWritten) new blob\(d.blobsWritten == 1 ? "" : "s")") }
                var text = parts.isEmpty ? "Clean Up finished: nothing needed removing." : "Clean Up finished: " + parts.joined(separator: ", ") + "."
                if d.repackLeftOut == true {
                    text += " The repacking was left out, because it would have been other work than the preview showed. Preview Clean Up again to do it."
                }
                show(text)
                Notifier.post("Clean Up finished", text)
            } else {
                show("Clean Up finished.")
            }
        default:
            show(j.message)
        }
    }

    // MARK: Full Check and the network

    /// Start or continue a Full Check. On a metered network (unless allowed) it waits instead.
    func startCheck(sample: Double?, maxRate: UInt64?, restart: Bool) async {
        guard let c = control else { return }
        checkOptions = (sample, maxRate)
        if network.metered && !settings.checkOnMetered && !restart {
            checkWaitsForNetwork = true
            pausedByNetwork = true
            show("This Mac is on \(network.description). The Full Check starts by itself on an ordinary network, or allow it in Settings → Performance.")
            return
        }
        do {
            try await c.send(.checkStart(sample: sample, maxRate: maxRate, restart: restart))
            checkWaitsForNetwork = false
            pausedByNetwork = false
            await poll()
        } catch {
            show(error)
        }
    }

    func pauseCheck() async {
        guard let c = control else { return }
        checkWaitsForNetwork = false
        pausedByNetwork = false
        do { try await c.send(.checkPause) } catch { show(error) }
    }

    private func networkChanged(_ state: NetworkState) {
        network = state
        applyNetworkPolicy()
    }

    /// Pause a running check on a metered network; continue it when the network is ordinary.
    private func applyNetworkPolicy() {
        guard phase == .unlocked, let c = control else { return }
        let checkRunning = job.map { $0.kind == "check" && !$0.pausing } ?? false
        let action = MeteredCheckPolicy.action(network: network, allowMetered: settings.checkOnMetered,
                                               checkRunning: checkRunning, waiting: checkWaitsForNetwork,
                                               otherJob: jobRunning && !checkRunning)
        switch action {
        case .none:
            break
        case .pause:
            checkWaitsForNetwork = true
            pausedByNetwork = true
            Task { try? await c.send(.checkPause) }
        case .resume:
            checkWaitsForNetwork = false
            let o = checkOptions
            Task { [weak self] in
                do {
                    try await c.send(.checkStart(sample: o.sample, maxRate: o.maxRate, restart: false))
                    self?.show("Back on an ordinary network: the Full Check continues.")
                    self?.pausedByNetwork = false
                } catch {
                    self?.show(error)
                }
            }
        }
    }

    // MARK: Actions on the mount

    func setMode(_ m: InternetMode) async {
        settings.internetMode = m
        guard let c = control else { return }
        do {
            try await c.send(.mode(m))
            await poll()
        } catch {
            show(error)
        }
    }

    func applyCache() async {
        guard let c = control else { return }
        do {
            try await c.send(.cache(ssdCap: settings.ssdCache, ramCap: settings.ramCache), timeout: 60)
            await poll()
        } catch {
            show(error)
        }
    }

    func clearCache() async {
        guard let c = control else { return }
        do {
            try await c.send(.cache(clear: true), timeout: 120)
            show("Cache cleared (pinned offline files are kept).")
            await poll()
        } catch {
            show(error)
        }
    }

    func setZipFolders(_ on: Bool) async {
        settings.zipFolders = on
        guard let c = control else { return }
        do { try await c.send(.zipFolders(on)) } catch { show(error) }
    }

    func openInFinder() {
        guard let mp = mountpoint else { return }
        NSWorkspace.shared.open(URL(fileURLWithPath: mp))
    }

    /// A Finder path inside the mount → the vault path ("/docs/a.txt").
    func vaultPath(for url: URL) -> String? {
        guard let mp = mountpoint else { return nil }
        let base = URL(fileURLWithPath: mp).standardizedFileURL.path
        let p = url.standardizedFileURL.path
        if p == base { return "/" }
        guard p.hasPrefix(base + "/") else { return nil }
        return String(p.dropFirst(base.count))
    }

    // MARK: Touch ID

    func enableTouchID(passphrase: String) async throws {
        guard let cli, let v = vault else { return }
        let reply = try await cli.json(QuickKeyReply.self, ["quick-unlock", "enable"], vault: v.id,
                                       secrets: ["PASSPHRASE": passphrase])
        let store = quickStore
        do {
            try await Task.detached { try store.save(vaultId: v.id, quickKey: reply.quickKey) }.value
        } catch {
            _ = try? await cli.check(["quick-unlock", "disable"], vault: v.id)
            throw error
        }
        await refreshVaults()
    }

    func disableTouchID() async {
        guard let cli, let v = vault else { return }
        quickStore.remove(vaultId: v.id)
        do {
            try await cli.check(["quick-unlock", "disable"], vault: v.id)
        } catch {
            show(error)
        }
        await refreshVaults()
    }

    /// Look for changes another Mac uploaded and show them in Finder.
    func checkForChanges() async {
        guard let c = control else { return }
        do {
            let r = try await c.send(.sync, as: SyncReply.self, timeout: 300)
            if r.downloaded {
                show("Changes from another Mac are now in Finder." + (r.notes.isEmpty ? "" : " " + r.notes.joined(separator: " ")))
                await poll()
                // The other Mac may have renamed the vault.
                await refreshVaults()
                Task { await refreshStorage() }
            } else {
                show("Up to date: no changes from other Macs.")
            }
        } catch {
            show(error)
        }
    }

    /// The trash of the place where the open vault is.
    var trash: TrashPlace { TrashPlace(of: vault?.backend ?? "drive") }

    /// Deleting a vault or removing it from this Mac stopped with this question.
    var removal: Removal?
    /// What is being done to a vault that leaves this Mac. The locked page shows it.
    var removing: String?

    /// Name the open vault, or take its name away with an empty one.
    func renameVault(_ name: String) async {
        guard let c = control else { return }
        do {
            try await c.send(.name(name), timeout: 180)
            await refreshVaults()
            await poll()
            show(name.isEmpty ? "The vault has no name now." : "The vault is now called \(vault?.title ?? name).")
        } catch {
            show(error)
        }
    }

    // MARK: Setup

    /// With `verify`, Google is asked too: whether it still accepts the sign-in, and whether the
    /// Drive API is turned on.
    func driveStatus(verify: Bool = false) async -> DriveStatus? {
        guard let cli else { return nil }
        return try? await cli.json(DriveStatus.self, ["drive", "status"] + (verify ? ["--verify"] : []))
    }

    /// Create a vault; returns the recovery kit.
    func createVault(backend: String, name: String, passphrase: String) async throws -> InitReply {
        guard let cli else { throw LTError.notFound("the locktight tool is missing") }
        let name = name.trimmingCharacters(in: .whitespacesAndNewlines)
        return try await cli.json(InitReply.self,
                                  ["init", "--backend", backend] + (name.isEmpty ? [] : ["--name=" + name]),
                                  secrets: ["NEW_PASSPHRASE": passphrase])
    }

    /// New recovery words that wait to be confirmed: for a setup that was cut off, or for the open
    /// vault (without a passphrase then).
    struct ResumedSetup {
        let kit: InitReply
        let passphrase: String?
    }

    var resumedSetup: ResumedSetup?

    /// The person has the 24 words of the open vault. LockTight checks that these words open it
    /// from Drive.
    @discardableResult
    func confirmWords(_ words: String) async throws -> KitConfirmation {
        guard let c = control else { throw LTError.notFound("LockTight is locked.") }
        let r = try await c.send(.confirmKit(words: words), as: KitConfirmation.self, timeout: 180)
        await poll()
        await refreshVaults()
        return r
    }

    /// New words for the open vault, because nobody has the earlier ones. The earlier ones go on
    /// working until the new ones are confirmed.
    func newWordsForOpenVault() async {
        guard let c = control else { return }
        do {
            resumedSetup = ResumedSetup(kit: try await c.send(.newKit, as: InitReply.self, timeout: 180), passphrase: nil)
            await poll()
        } catch {
            show(error)
        }
    }

    /// New recovery words for the chosen vault, which takes no files yet. The earlier ones were
    /// never stored, so nobody can show them again.
    func resumeSetup(passphrase: String) async {
        guard let cli, let v = vault else { return }
        phase = .unlocking
        do {
            let kit = try await cli.json(InitReply.self, ["kit", "new"], vault: v.id,
                                         secrets: ["PASSPHRASE": passphrase])
            banner = nil
            resumedSetup = ResumedSetup(kit: kit, passphrase: passphrase)
        } catch {
            show(error)
        }
        phase = .locked
    }

    /// The person showed that they have the words. LockTight checks that these words open the
    /// vault from Drive; only then does it take files.
    @discardableResult
    func confirmKit(_ kit: InitReply, passphrase: String) async throws -> KitConfirmation {
        guard let cli else { throw LTError.notFound("the locktight tool is missing") }
        return try await cli.json(KitConfirmation.self, ["kit", "confirm"], vault: kit.vaultId,
                                  secrets: ["PASSPHRASE": passphrase, "RECOVERY_WORDS": kit.words])
    }

    /// Also for a vault that is on this Mac already: then it gets the new passphrase, and
    /// everything else stays.
    func recoverVault(backend: String, words: [String], passphrase: String) async throws {
        guard let cli else { throw LTError.notFound("the locktight tool is missing") }
        let r = try await cli.json(RecoverReply.self, ["recover", "--backend", backend],
                                   secrets: ["RECOVERY_WORDS": words.joined(separator: " "),
                                             "NEW_PASSPHRASE": passphrase])
        settings.selectedVault = r.vaultId
    }

    /// After setup: pick the new vault and unlock it with the passphrase just chosen.
    func finishSetup(vaultId: String, passphrase: String) async {
        settings.selectedVault = vaultId
        addingVault = false
        forgotten = nil
        resumedSetup = nil
        phase = .locked
        await refreshVaults()
        await unlock(passphrase: passphrase)
    }
}
