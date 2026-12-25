import AppKit
import LockTightKit
import SwiftUI

/// Encrypted backups of folders on this Mac (plan §12). Independent of the vault: they run
/// while LockTight is locked, with their own key file.
@MainActor @Observable
final class BackupModel {
    var loaded = false
    var sets: [String] = []
    var status: BackupStatus?
    /// There is a backup, but this Mac cannot read what it keeps about it: what the tool said.
    var unreadable: String?
    var banner: Banner?
    /// A backup run is going on.
    var running = false
    var runIsScheduled = false
    var progress: BackupProgress?
    var lastReport: BackupRunReport?
    /// Why the next scheduled backup is waiting, if it is.
    var waitingReason: String?
    /// The key file just made (setup or a new key), until it's checked.
    var newKeyFile: String?
    /// A key file that cannot be checked before its own passphrase is typed.
    struct LockedKey: Identifiable {
        let file: URL
        /// What was wrong with the last one typed.
        var problem: String?
        var id: String { file.path }
    }
    var lockedKey: LockedKey?
    var restoring = false
    var restoreProgress: BackupProgress?
    var restoreResult: BackupRestoreReply?
    /// Open the restore sheet (from the setup screen's "Restore from Backup").
    var showRestore = false
    var busy = false

    @ObservationIgnored private var client: BackupClient?
    @ObservationIgnored private var network: () -> NetworkState = { NetworkState() }
    @ObservationIgnored private var autoPaused: () -> Bool = { false }
    @ObservationIgnored private var signedOut: () -> Bool = { false }
    @ObservationIgnored private var noteSignedOut: () -> Void = {}
    /// The last backup ended because Google had signed LockTight out.
    @ObservationIgnored private var lostSignIn = false
    /// That backup was to compare every file's contents.
    @ObservationIgnored private var comparedContents = false
    @ObservationIgnored private var runTask: CLIStream?
    @ObservationIgnored private var restoreTask: CLIStream?
    @ObservationIgnored private var schedulerTask: Task<Void, Never>?
    @ObservationIgnored private var wakeObserver: NSObjectProtocol?
    @ObservationIgnored private var lastAttempt: Date?
    @ObservationIgnored private var remindedKeyCheck = false
    @ObservationIgnored private var remindedUnreadable = false
    @ObservationIgnored private var remindedOverdue: Date?

    init() {}

    /// A model frozen with sample data, for screenshots.
    init(preview status: BackupStatus?, sets: [String], unreadable: String? = nil) {
        self.status = status
        self.sets = sets
        self.unreadable = unreadable
        loaded = true
    }

    var available: Bool { client != nil }
    var hasBackup: Bool { !sets.isEmpty }
    var currentSet: String? { sets.contains("main") ? "main" : sets.first }

    var nextRun: Date? {
        // A disk that is not connected is an ordinary wait; the others need the person.
        guard let s = status, !s.needsKeyCheck, s.placeProblem == .missing || s.cannotRunReason == nil
        else { return nil }
        if BackupSchedule.isDue(s.schedule, lastSuccess: s.handledAt, lastAttempt: lastAttempt, now: Date()) {
            return Date()
        }
        return BackupSchedule.nextSlot(s.schedule, after: Date())
    }

    /// One line for the menu bar window.
    var menuLine: String? {
        if hasBackup, unreadable != nil { return "Backups have stopped and need you" }
        guard hasBackup, let s = status else { return nil }
        if running {
            let what = transferState.label.map { "Backup: \($0.lowercased())" } ?? "Backing up…"
            if let f = progress?.fraction { return "\(what) \(Int(f * 100))%" }
            return what
        }
        if s.needsKeyCheck { return "Backup waits for its key file to be checked" }
        if s.placeProblem != .missing, let why = s.cannotRunReason { return "Backup waits: \(why)" }
        if let r = s.lastRun, !r.ok { return r.stopped == true ? "Last backup was stopped" : "Last backup failed" }
        if let t = s.lastSuccessAt {
            let d = Date(timeIntervalSince1970: TimeInterval(t))
            return "Backed up \(Fmt.relative(d))"
        }
        return "Not backed up yet"
    }

    func show(_ text: String, error: Bool = false) {
        banner = Banner(text: text, isError: error)
    }

    func show(_ error: Error) {
        if case LTError.signedOut = error {
            // The sign-in card on the page says it, with the button that fixes it.
            noteSignedOut()
            return
        }
        show(error.localizedDescription, error: true)
    }

    // MARK: Start and refresh

    func attach(cli: CLI, network: @escaping () -> NetworkState, autoPaused: @escaping () -> Bool,
                signedOut: @escaping () -> Bool, noteSignedOut: @escaping () -> Void)
    {
        client = BackupClient(cli: cli)
        self.network = network
        self.autoPaused = autoPaused
        self.signedOut = signedOut
        self.noteSignedOut = noteSignedOut
        wakeObserver = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.didWakeNotification, object: nil, queue: .main
        ) { [weak self] _ in
            Task { @MainActor in
                // Give the network a moment to come back.
                try? await Task.sleep(nanoseconds: 60_000_000_000)
                await self?.maybeRunScheduled()
            }
        }
        schedulerTask = Task { [weak self] in
            await self?.refresh()
            while !Task.isCancelled {
                await self?.maybeRunScheduled()
                try? await Task.sleep(nanoseconds: 600_000_000_000)
            }
        }
    }

    func refresh() async {
        guard let client else { return }
        do {
            sets = try await client.sets()
            status = hasBackup ? try await client.status(set: currentSet) : nil
            unreadable = nil
            if let s = status, !s.needsKeyCheck { newKeyFile = nil }
        } catch {
            if hasBackup, status == nil {
                unreadable = error.localizedDescription // the page shows it
            } else {
                show(error)
            }
        }
        loaded = true
    }

    // MARK: Setup and the key file

    func setUp(folders: [URL], target: String, keyFolder: URL?, passphrase: String?,
               allowSynced: Bool) async -> Bool
    {
        guard let client else { return false }
        busy = true
        defer { busy = false }
        do {
            let r = try await client.initBackup(set: "main", folders: folders, target: target,
                                                keyFolder: keyFolder, allowSynced: allowSynced,
                                                keyPassphrase: passphrase)
            newKeyFile = r.keyFile
            banner = nil
            await refresh()
            return true
        } catch {
            show(error)
            return false
        }
    }

    func verifyKey(_ file: URL, passphrase: String? = nil) async {
        guard let client else { return }
        busy = true
        defer { busy = false }
        do {
            // A key file still in Downloads is the copy that should have been moved: checking
            // that one proves nothing about the USB copy.
            if let saved = status?.keySavedPath ?? newKeyFile,
               file.standardizedFileURL.path == URL(fileURLWithPath: saved).standardizedFileURL.path,
               saved.contains("/Downloads/")
            {
                show("That's the copy in Downloads. Move the key file to a USB drive first, then choose it there.", error: true)
                return
            }
            let r = try await client.verifyKey(set: currentSet, file: file, trashDownloadsCopy: false,
                                               keyPassphrase: passphrase)
            lockedKey = nil
            await refresh()
            newKeyFile = nil
            if let c = r.keyCopyInDownloads { offerToTrashDownloadsCopy(c) }
            if let w = r.warnings, !w.isEmpty {
                show("The key file matches this backup, but \(w.joined(separator: ". Also, ")).", error: true)
            } else if r.keyCopyInDownloads == nil {
                show("Key file checked: it matches this backup (\(r.backupId)). Backups can run.")
            }
        } catch LTError.keyPassphraseNeeded {
            lockedKey = LockedKey(file: file)
        } catch {
            // The question stays open, and says what was wrong.
            if lockedKey != nil {
                lockedKey?.problem = error.localizedDescription
            } else {
                show(error)
            }
        }
    }

    func offerToTrashDownloadsCopy(_ path: String) {
        let a = NSAlert()
        a.messageText = "Key file checked. Move the copy in Downloads to the Trash?"
        a.informativeText = "The key file on your USB drive matches this backup. A second copy is still at \(path). Anyone who gets this Mac and that file can open your backups."
        a.addButton(withTitle: "Move to Trash")
        a.addButton(withTitle: "Keep It")
        NSApp.activate(ignoringOtherApps: true)
        if a.runModal() == .alertFirstButtonReturn {
            do {
                var out: NSURL?
                try FileManager.default.trashItem(at: URL(fileURLWithPath: path), resultingItemURL: &out)
                show("Key file checked, and the copy in Downloads is in the Trash. Empty the Trash to remove it for good.")
            } catch {
                show(error)
            }
        } else {
            show("Key file checked. The copy in Downloads stays; move it off this Mac when you can.")
        }
        Task { await refresh() }
    }

    func trashDownloadsCopy() {
        guard let p = status?.keyCopyInDownloads else { return }
        offerToTrashDownloadsCopy(p)
    }

    func newKey(keyFolder: URL?, passphrase: String?, allowSynced: Bool) async -> Bool {
        guard let client else { return false }
        busy = true
        defer { busy = false }
        do {
            let r = try await client.newKey(set: currentSet, keyFolder: keyFolder, allowSynced: allowSynced,
                                            keyPassphrase: passphrase)
            newKeyFile = r.keyFile
            await refresh()
            show("New key saved. Move it to a USB drive and check it; the next backup then uploads everything under the new key. Keep the old key file until this page no longer shows the old backup.")
            return true
        } catch {
            show(error)
            return false
        }
    }

    // MARK: Running

    /// `compareContents`: read every file instead of only those that seem to have changed.
    func backUpNow(scheduled: Bool = false, compareContents: Bool = false) async {
        guard let client, !running, hasBackup else { return }
        comparedContents = compareContents
        running = true
        runIsScheduled = scheduled
        progress = nil
        lastAttempt = Date()
        lostSignIn = false
        defer {
            running = false
            runTask = nil
            progress = nil
        }
        do {
            let t = try client.runTask(set: currentSet, compareContents: compareContents)
            runTask = t
            let r = try await t.run { [weak self] line in
                if let p = BackupProgress.parse(line) {
                    Task { @MainActor in
                        self?.progress = p
                        if p.needsSignIn == true { self?.noteSignedOut() }
                    }
                }
            }
            if r.wasStopped {
                await refresh()
                show("Backup stopped. Your earlier backups are untouched. The next backup removes what this one had uploaded and starts over.")
                return
            }
            let rep = try r.lastJSON(BackupRunReport.self)
            lastReport = rep
            await refresh()
            let msg = "Backup done. " + rep.summary
            if !scheduled { show(msg) }
            if !rep.unfixable.isEmpty {
                show("Backup done, but \(rep.unfixable.count) file(s) point at damaged data and are no longer on this Mac: \(rep.unfixable.prefix(3).joined(separator: ", "))", error: true)
                Notifier.post("Backup needs attention", "\(rep.unfixable.count) file(s) could not be backed up again.", force: true)
            } else if !rep.warnings.isEmpty {
                // Also after a scheduled backup: a file that is never backed up must not go unseen.
                show(msg + " See the notes under Backups.", error: true)
                Notifier.post("Backup done, with notes", rep.warnings.prefix(2).joined(separator: " "), force: true)
            } else if scheduled {
                Notifier.post("Backup done", rep.summary)
            }
        } catch {
            await refresh()
            if case LTError.signedOut = error {
                lostSignIn = true
                noteSignedOut()
                return
            }
            show("The backup didn't finish: \(error.localizedDescription)", error: true)
            Notifier.post("Backup didn't finish", error.localizedDescription, force: true)
        }
    }

    /// After a new sign-in: run the backup the old one held up. One that waits in the middle
    /// carries on by itself.
    func retryAfterSignIn() async {
        guard !running else { return }
        if lostSignIn {
            await backUpNow(scheduled: runIsScheduled, compareContents: comparedContents)
        } else {
            await maybeRunScheduled()
        }
    }

    /// Whether the running backup can be paused, and how far a pause or stop has got.
    var transferState: TransferState { running ? (progress?.transferState ?? .fixed) : .fixed }

    func pauseRun() { runTask?.send(.pause) }
    func resumeRun() { runTask?.send(.resume) }
    func stopRun() {
        // While it only scans, too: the command waits in the pipe until the backup reads it.
        if runTask?.send(.stop) != true { runTask?.cancel() }
    }

    /// Run the scheduled backup if it's due and this Mac is ready for it. One that has waited for
    /// long is told once a week: nobody looks at a page to see that nothing happens.
    func maybeRunScheduled() async {
        await runIfDue()
        guard let why = waitingReason, let t = status?.lastSuccessAt, !running,
              let days = BackupSchedule.overdueDays(status?.schedule ?? "", lastSuccess: Date(timeIntervalSince1970: TimeInterval(t))),
              remindedOverdue?.age().map({ $0 > 7 * 86_400 }) ?? true
        else { return }
        remindedOverdue = Date()
        Notifier.post("No backup for \(days) days", why, force: true)
    }

    private func runIfDue() async {
        await refresh()
        if unreadable != nil, !remindedUnreadable {
            remindedUnreadable = true
            Notifier.post("Backups have stopped", "LockTight cannot read this backup's settings. Open Backups to go on.", force: true)
        }
        guard let s = status, hasBackup, !running, !restoring else { return }
        if s.keyCheckDue, !remindedKeyCheck {
            remindedKeyCheck = true
            Notifier.post("Check your backup key file",
                          "It's been a year. Plug in the USB drive and choose Verify Key File… in Backups.")
        }
        if s.needsKeyCheck {
            waitingReason = "Backups start once the key file is checked."
            return
        }
        // The page says so itself while automatic uploads are paused.
        if autoPaused() {
            waitingReason = nil
            return
        }
        let recently = lastAttempt?.age().map { $0 < 3600 } ?? false
        guard BackupSchedule.isDue(s.schedule, lastSuccess: s.handledAt, lastAttempt: lastAttempt, now: Date())
            || (s.readableAgain() && !recently)
        else {
            waitingReason = nil
            return
        }
        if let why = s.cannotRunReason {
            waitingReason = "The scheduled backup waits: \(why)."
            return
        }
        if s.isDriveTarget && signedOut() {
            waitingReason = "The scheduled backup waits: sign in with Google again first."
            return
        }
        let available = s.localTargetPath.map { FileManager.default.fileExists(atPath: $0) } ?? true
        switch BackupRunPolicy.scheduled(network: network(), onACPower: PowerSource.onACPower(),
                                         driveTarget: s.isDriveTarget, targetAvailable: available)
        {
        case .run:
            waitingReason = nil
            await backUpNow(scheduled: true)
        case .wait(let why):
            waitingReason = "The scheduled backup waits: \(why)."
        }
    }

    // MARK: Settings

    func change(addFolders: [URL] = [], removeFolders: [String] = [], addExcludes: [String] = [],
                removeExcludes: [String] = [], schedule: String? = nil) async
    {
        guard let client else { return }
        do {
            status = try await client.config(set: currentSet, addFolders: addFolders,
                                             removeFolders: removeFolders, addExcludes: addExcludes,
                                             removeExcludes: removeExcludes, schedule: schedule)
        } catch {
            show(error)
        }
    }

    /// Say where the backup's files are now, or begin a new backup in an empty place.
    func setTarget(_ target: String, startAgain: Bool) async {
        guard let client else { return }
        busy = true
        defer { busy = false }
        do {
            let r = try await client.setTarget(set: currentSet, target: target, startAgain: startAgain)
            lastReport = nil
            await refresh()
            let place = status?.targetLabel ?? r.target
            if r.startedAgain {
                show("A new backup begins in \(place), with the same key. The next backup uploads everything. The old place stays as it is.")
            } else if r.versionsMissing.isEmpty {
                show("This backup is now kept in \(place).")
            } else {
                let list = r.versionsMissing.map(String.init).joined(separator: ", ")
                show("This backup is now kept in \(place). Version \(list) is not there; the next backup uploads again what is missing.")
            }
        } catch {
            show(error)
        }
    }

    func pin(_ version: UInt64?) async {
        guard let client else { return }
        do {
            try await client.pin(set: currentSet, version: version)
            await refresh()
        } catch {
            show(error)
        }
    }

    /// The trash of the place where this backup is.
    var trash: TrashPlace { TrashPlace(of: status?.target ?? "drive") }

    func deleteOldBackup() async {
        guard let client else { return }
        busy = true
        defer { busy = false }
        do {
            try await client.deleteOld(set: currentSet)
            await refresh()
            show("The old backup is in the trash. \(trash.about)")
        } catch {
            show(error)
        }
    }

    func forget() async {
        guard let client else { return }
        do {
            try await client.forget(set: currentSet)
            lastReport = nil
            await refresh()
            show("This Mac no longer backs up. The backups stay on the target; the key file can still restore them.")
        } catch {
            show(error)
        }
    }

    func deleteBackup() async {
        guard let client else { return }
        let trash = trash
        do {
            let r = try await client.delete(set: currentSet)
            lastReport = nil
            await refresh()
            let size = ByteCountFormatter.string(fromByteCount: Int64(r.bytes), countStyle: .file)
            var text = "Moved the backup's \(r.files) files (\(size)) to the trash. \(trash.about)"
            if r.filesOfEarlierKeys > 0 { text += " \(r.filesOfEarlierKeys) of them were made with an earlier key." }
            if let n = r.notes, !n.isEmpty { text += " " + n.joined(separator: " ") }
            show(text)
        } catch {
            await refresh()
            show(error)
        }
    }

    // MARK: Restore

    func versions(key: BackupKeySource, target: String?, passphrase: String?) async throws -> BackupVersionsReply {
        guard let client else { throw LTError.notFound("the locktight tool is missing") }
        return try await client.versions(key: key, target: target, keyPassphrase: passphrase)
    }

    func restore(key: BackupKeySource, target: String?, version: UInt64, to: URL, overwrite: Bool,
                 passphrase: String?) async
    {
        guard let client, !restoring else { return }
        restoring = true
        restoreResult = nil
        restoreProgress = nil
        defer {
            restoring = false
            restoreTask = nil
        }
        do {
            let t = try client.restoreTask(key: key, target: target, version: String(version), to: to,
                                           overwrite: overwrite, keyPassphrase: passphrase)
            restoreTask = t
            let r = try await t.run { [weak self] line in
                if let p = BackupProgress.parse(line) {
                    Task { @MainActor in self?.restoreProgress = p }
                }
            }
            // A restore with problems exits non-zero but still prints its report.
            let text = String(decoding: r.stdout, as: UTF8.self)
            if let line = text.split(separator: "\n").last(where: { $0.hasPrefix("{\"version\"") }),
               let rep = try? LT.decoder.decode(BackupRestoreReply.self, from: Data(line.utf8))
            {
                restoreResult = rep
                Notifier.post("Restore finished", "\(rep.filesRestored) file(s) restored to \(to.lastPathComponent).")
            } else {
                throw LTError.cli(r.errorMessage)
            }
        } catch {
            show(error)
        }
    }

    func stopRestore() {
        restoreTask?.cancel()
    }
}
