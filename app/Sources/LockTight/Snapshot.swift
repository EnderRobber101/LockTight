import AppKit
import LockTightKit
import SwiftUI

/// `LockTight --snapshot DIR [PART]`: draws each screen with sample data into PNG files, to check
/// layouts without running the app (no vault, no CLI, no screen recording needed). The sample
/// words are not a real recovery kit.
@MainActor
enum Snapshot {
    /// Only the pictures with this in their name.
    static var only: String?

    static func run(into dir: URL) {
        let app = NSApplication.shared
        app.setActivationPolicy(.prohibited)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)

        let vault = VaultEntry(id: "0b9e92e583e069b9a4834a34f97b80ca", backend: "drive",
                               createdAt: 0, isDefault: true, dir: "/tmp", quickUnlock: true,
                               mounted: nil, name: "Family photos")

        let locked = AppModel(preview: .locked)
        locked.vaults = [vault]

        let unlocked = AppModel(preview: .unlocked)
        unlocked.vaults = [vault]
        unlocked.mountpoint = "/Users/you/LockTight"
        unlocked.unlockedAt = Date().addingTimeInterval(-600)
        unlocked.status = sampleStatus(job: """
            {"kind":"upload","started":0,"phase":"uploading","bytes_read":734003200,
             "bytes_uploaded":536870912,"bytes_downloaded":0,"total_bytes":1258291200,
             "files_done":41,"total_files":96,"pausing":false,"can_pause":true,"paused":false,"stopping":false}
            """, lastJob: "null", staged: 3)
        unlocked.settings.autoUploadsPausedUntil = nil

        unlocked.storage = decode("""
            {"space":{"service":"Google Drive","total":16106127360,"used":14710262988,"free":1395864372,"trash":838860800},
             "space_error":null,"vault_bytes":9932111872,"blob_bytes":9395240960,"parity_bytes":536870912,
             "other_bytes":4194304,"files":1843,"file_bytes":8912345678,"wasted_bytes":402653184,
             "deleted_files":12,"deleted_bytes":52428800,"pending_upload_bytes":0,
             "last_check":{"at":\(Int(Date().timeIntervalSince1970) - 3 * 86400),"finished":true,"clean":true,"sample":null},
             "warning":{"level":"low","message":"Google Drive is getting full: 1.30 GiB of 15.00 GiB left. Emptying the Drive trash frees 800.00 MiB."}}
            """)
        unlocked.storageUpdated = Date().addingTimeInterval(-120)

        // Cut-off Finder edits, a file list that went back, and a vault whose kit was never confirmed.
        let edits: [LeftOut] = decode("""
            [{"path":"/Taxes/2026/statement.numbers","reason":"the Mac lost power while it was written: 1.2 MiB of 4.8 MiB are left"},
             {"path":"/Notes/a rather long file name that does not fit on one line, final version 3.docx","reason":"it was edited with an older version of LockTight, which did not record exactly which item in the vault it belongs to"},
             {"path":"/Recovered Files 2026-12-24 at 09.41","reason":"LockTight found these files on this Mac without their names. Open them, name them, and move them to where they belong. What stays in here is uploaded only if you keep it"}]
            """)
        render(IncompleteEditsCard(edits: edits, keep: { _ in }, discard: { _ in }).padding(16).frame(width: 640), "incomplete-edits", dir)
        // A vault that asks for its recovery words once, notes about Finder changes, and a lock that is
        // not confirmed.
        render(NotesCard(notes: ["\"Budget.xlsx\" was changed on another Mac too. Your version is kept as \"Budget (from this Mac).xlsx\"."], seen: {})
            .padding(16).frame(width: 640), "changes-notes", dir)
        let asks = AppModel(preview: .unlocked)
        asks.vaults = [vault]
        asks.mountpoint = "/Users/you/LockTight"
        asks.status = sampleStatus(job: "null", lastJob: "null", staged: 3)
        asks.status?.kit = .unknown
        render(MainWindow().environment(asks).frame(width: 900, height: 620), "window-asks-words", dir)
        render(MenuContent().environment(asks), "menu-asks-words", dir)
        render(KitCheckSheet(shown: .constant(true)).environment(asks), "sheet-enter-words", dir)
        let sampleWords = Array(repeating: "example", count: 24).joined(separator: " ")
        asks.resumedSetup = .init(kit: decode("""
            {"vault_id":"\(vault.id)","words":"\(sampleWords)","kit_text":"x","version":1}
            """), passphrase: nil)
        render(MainWindow().environment(asks).frame(width: 900, height: 620), "window-new-words", dir)
        // Offline files that could not all be downloaded, and a check that did not get to every file.
        let some = AppModel(preview: .unlocked)
        some.vaults = [vault]
        some.mountpoint = "/Users/you/LockTight"
        some.status = sampleStatus(job: "null", lastJob: sampleCheckResult
            .replacingOccurrences(of: "\"clean\":false", with: "\"clean\":true")
            .replacingOccurrences(of: "\"files_unverified\":0", with: "\"files_unverified\":3"), staged: 0)
        some.status?.offlineProblem = "the Internet connection was lost"
        some.section = .offline
        render(MainWindow().environment(some).frame(width: 900, height: 620), "window-offline-incomplete", dir)
        some.section = .check
        render(MainWindow().environment(some).frame(width: 900, height: 620), "window-check-incomplete", dir)
        // Opening at login is asked once. And LockTight was opened from its disk image.
        let first = AppModel(preview: .unlocked, login: LoginItem(pretend: .off))
        first.settings.askedAboutLogin = false
        first.vaults = [vault]
        first.mountpoint = "/Users/you/LockTight"
        first.status = sampleStatus(job: "null", lastJob: "null", staged: 0)
        render(MainWindow().environment(first).frame(width: 900, height: 620), "window-login", dir)
        render(Form { AutoUploadSettings() }.formStyle(.grouped).frame(width: 520).environment(first), "settings-uploads-login", dir)
        render(GeneralSettings().environment(AppModel(preview: .locked, login: LoginItem(pretend: .needsApproval))).frame(width: 520),
               "settings-login-approval", dir)
        let mute = AppModel(preview: .unlocked)
        Notifier.pretendOff = true
        mute.notificationsOff = true
        mute.settings.askedAboutNotifications = false
        mute.vaults = [vault]
        mute.mountpoint = "/Users/you/LockTight"
        mute.status = sampleStatus(job: "null", lastJob: "null", staged: 0)
        render(MainWindow().environment(mute).frame(width: 900, height: 620), "window-notifications-off", dir)
        render(GeneralSettings().environment(mute).frame(width: 520), "settings-notifications-off", dir)
        Notifier.pretendOff = nil
        let inImage = AppModel(preview: .locked, login: LoginItem(pretend: .off, misplaced: true))
        inImage.vaults = [vault]
        render(MainWindow().environment(inImage).frame(width: 900, height: 620), "window-in-disk-image", dir)
        // The automatic lock: a few minutes before, and while it waits for a copy or a download.
        some.section = .overview
        some.unlockedAt = Date().addingTimeInterval(-56 * 60)
        some.lockStep = .soon
        render(MainWindow().environment(some).frame(width: 900, height: 620), "window-lock-soon", dir)
        render(MenuContent().environment(some), "menu-lock-soon", dir)
        some.lockStep = .wait(.copy)
        render(MenuContent().environment(some), "menu-lock-waits", dir)
        some.lockWhenIdle = true
        render(MenuContent().environment(some), "menu-lock-asked", dir)
        some.lockWhenIdle = false
        some.lockStep = .wait(.download)
        some.section = .offline
        some.status?.inUse = FolderUse(offlineLeft: 23_400_000_000, offlineAgo: 1)
        render(MainWindow().environment(some).frame(width: 900, height: 620), "window-offline-downloading", dir)
        let unsure = AppModel(preview: .locking)
        unsure.vaults = [vault]
        unsure.lockProblem = "LockTight asked the vault to lock, but its process is still running, so the vault's keys may still be in this Mac's memory. LockTight keeps trying. To be sure, restart this Mac."
        render(MainWindow().environment(unsure).frame(width: 900, height: 620), "window-lock-unsure", dir)
        render(MenuContent().environment(unsure), "menu-lock-unsure", dir)

        let wentBack = AppModel(preview: .locked)
        wentBack.vaults = [vault]
        wentBack.stopped = .init(vault: vault.id, status: CLIResult.fileListLostStatus,
                                 said: "rollback detected: Google Drive holds version 41, but this Mac has seen version 42")
        render(MainWindow().environment(wentBack).frame(width: 900, height: 620), "window-file-list-lost", dir)
        render(MenuContent().environment(wentBack), "menu-file-list-lost", dir)
        removalPages(vault, dir)
        let unconfirmed = AppModel(preview: .locked)
        unconfirmed.vaults = [VaultEntry(id: vault.id, backend: "drive", createdAt: 0, isDefault: true, dir: "/tmp",
                                         quickUnlock: false, mounted: nil, name: "Family photos", kit: .unfinished)]
        render(MainWindow().environment(unconfirmed).frame(width: 760, height: 520), "window-finish-setup", dir)
        render(MenuContent().environment(unconfirmed), "menu-finish-setup", dir)

        // Google signed LockTight out: locked, and in the middle of an upload.
        let outLocked = AppModel(preview: .locked)
        outLocked.vaults = [vault]
        outLocked.googleSignedOut = true
        render(MenuContent().environment(outLocked), "menu-signed-out", dir)
        render(MainWindow().environment(outLocked).frame(width: 900, height: 620), "main-signed-out-locked", dir)
        let outUploading = AppModel(preview: .unlocked)
        outUploading.vaults = [vault]
        outUploading.mountpoint = "/Users/you/LockTight"
        outUploading.googleSignedOut = true
        outUploading.status = sampleStatus(job: """
            {"kind":"commit","started":0,"phase":"uploading","bytes_read":734003200,
             "bytes_uploaded":536870912,"bytes_downloaded":0,"total_bytes":1258291200,
             "files_done":41,"total_files":96,"pausing":false,"can_pause":true,"paused":false,"stopping":false,
             "needs_sign_in":true}
            """, lastJob: "null", staged: 3)
        render(MenuContent().environment(outUploading), "menu-signed-out-upload", dir)
        render(OverviewView().environment(outUploading).frame(width: 760, height: 900), "overview-signed-out", dir)

        let checked = AppModel(preview: .unlocked)
        checked.vaults = [vault]
        checked.mountpoint = "/Users/you/LockTight"
        checked.section = .check
        checked.status = sampleStatus(job: "null", lastJob: sampleCheckResult, staged: 0)

        // An upload of Finder changes, paused, with automatic uploads on a break too.
        let paused = AppModel(preview: .unlocked)
        paused.vaults = [vault]
        paused.mountpoint = "/Users/you/LockTight"
        paused.section = .changes
        paused.status = sampleStatus(job: """
            {"kind":"commit","started":0,"phase":"uploading","bytes_read":734003200,
             "bytes_uploaded":536870912,"bytes_downloaded":0,"total_bytes":1258291200,
             "files_done":41,"total_files":96,"pausing":true,"can_pause":true,"paused":true,"stopping":false}
            """, lastJob: "null", staged: 3)
        paused.pauseAutoUploads(.tomorrow)
        render(MenuContent().environment(paused), "menu-paused", dir)
        render(MainWindow().environment(paused).frame(width: 900, height: 620), "window-paused", dir)
        render(Form { AutoUploadSettings() }.formStyle(.grouped).frame(width: 520).environment(paused),
               "settings-uploads-paused", dir)
        paused.settings.autoUploadsPausedUntil = nil
        let ask = TransferControls(state: .running, noun: "upload",
                                   stopNote: "What it sent so far is removed from Drive. Your Finder changes stay on this Mac, and the next upload starts over. Pause keeps what was sent.",
                                   pause: {}, resume: {}, stop: {}, asking: true)
        render(ask.environment(paused).padding(14).frame(width: 330), "stop-asking-menu", dir)
        render(ask.environment(paused).padding(14).frame(width: 640), "stop-asking-window", dir)

        // This Mac's disk is nearly full.
        for (level, refused) in [("full", "1766400000"), ("low", "null")] {
            let m = AppModel(preview: .unlocked)
            m.vaults = [vault]
            m.mountpoint = "/Users/you/LockTight"
            m.status = sampleStatus(job: "null", lastJob: "null", staged: 9)
            m.status?.disk = decode(#"{"free":\#(level == "full" ? 4_831_838_208 : 8_160_437_862),"reserve":5368709120,"level":"\#(level)","refused_at":\#(refused)}"#)
            render(MainWindow().environment(m).frame(width: 900, height: 620), "window-disk-\(level)", dir)
            render(MenuContent().environment(m), "menu-disk-\(level)", dir)
        }

        let setup = AppModel(preview: .setup)
        setup.banner = Banner(text: "Google sign-in was cancelled.", isError: true)

        render(CheckView().environment(checked).frame(width: 700, height: 640), "check-page", dir)
        render(MenuContent().environment(locked), "menu-locked", dir)
        render(MenuContent().environment(unlocked), "menu-unlocked", dir)
        render(MainWindow().environment(unlocked).frame(width: 900, height: 620), "window-overview", dir)
        render(MainWindow().environment(unlocked)
            .background(Color(nsColor: .windowBackgroundColor)).frame(width: 900, height: 620),
            "window-overview-dark", dir, dark: true)
        for s in Section.allCases where s != .overview && s != .check {
            unlocked.section = s
            let slug = s.rawValue.lowercased().replacingOccurrences(of: " & ", with: "-").replacingOccurrences(of: " ", with: "-")
            render(MainWindow().environment(unlocked).frame(width: 900, height: 620), "window-\(slug)", dir)
        }
        unlocked.section = .overview
        render(MainWindow().environment(checked).frame(width: 900, height: 680), "window-check", dir)
        let inspect: InspectReply = decode(#"""
            {"service":"Google Drive","items":[
              {"name":"1653164e-7f34-acb7-c423-990db7f96652","size":1048576,"what":"catalog snapshot v8","ours":true,"kind":"catalog","role":"The file list, version 8: every file and folder name, size, checksum and where each file's pieces are, encrypted and signed (ML-DSA-87 with Ed25519) so any change to it is noticed. This is the copy in use.","files":[],"file_count":0,"deleted_count":0,"protects":[]},
              {"name":"2119d2af-2165-d3c1-2d22-ce99d7b1bbf1","size":1048576,"what":"lease","ours":true,"kind":"lease","role":"The write lock: while a Mac uploads or cleans up, it says which one (encrypted), so two Macs never change the vault at the same time.","files":[],"file_count":0,"deleted_count":0,"protects":[]},
              {"name":"3cd7ace2-0798-ac55-c0eb-fe978aacea4f","size":268435456,"what":"parity P of group 1","ours":true,"kind":"parity","group":1,"role":"Parity for group 1: with the group's 2 parity files, LockTight can rebuild up to 2 blobs that are damaged or missing among its 3 data blobs, listed below. It is computed from the encrypted blobs, so it reveals nothing they don't.","files":[],"file_count":0,"deleted_count":0,"protects":["4004d8a8-3a27-e8f5-ccfa-d8c67b675af1","5a1c2f00-1111-2222-3333-444455556666","6b2d3e11-7777-8888-9999-aaaabbbbcccc"]},
              {"name":"4004d8a8-3a27-e8f5-ccfa-d8c67b675af1","size":268435456,"what":"blob (group 1, slot 3)","ours":true,"kind":"blob","group":1,"live_bytes":188743680,"role":"Encrypted, compressed pieces of your files: 12 files and 2 deleted files you can still restore, 180.00 MiB in use of 256.00 MiB (70% full). One of 3 blobs in parity group 1; its 2 parity files can rebuild it if it is damaged or lost.","files":["/Photos/2026/beach.raw","/Photos/2026/sunset.raw","/Documents/Taxes/2025 return.pdf","/Documents/Taxes/receipts.zip"],"file_count":12,"deleted_count":2,"protects":["3cd7ace2-0798-ac55-c0eb-fe978aacea4f","9f00aa11-2222-3333-4444-555566667777"]},
              {"name":"5e6f7a8b-0000-1111-2222-333344445555","size":268435456,"what":"blob (active tail; not yet in a parity group)","ours":true,"kind":"tail","live_bytes":31457280,"role":"Your newest small files, packed together: 8 files, 30.00 MiB in use of 256.00 MiB (12% full). It is rewritten as you add files and sealed once full; until then parity doesn't cover it.","files":["/Notes/todo.md"],"file_count":8,"deleted_count":0,"protects":[]},
              {"name":"7cb179e5-6dc6-2232-b87b-d6b5ca3c624b","size":1048576,"what":"not this vault's","ours":false,"kind":"other","role":"Not this vault's: another vault in the same folder, a backup, or a file that isn't LockTight's. This vault's keys can't read it, and LockTight never changes it from here.","files":[],"file_count":0,"deleted_count":0,"protects":[]},
              {"name":"a0077fd5-f453-19f7-5416-8f85719396c0","size":1048576,"what":"vault config (sealed to the recovery kit)","ours":true,"kind":"recovery","role":"The vault's keys, sealed so that only your 24-word recovery kit can open them.","files":[],"file_count":0,"deleted_count":0,"protects":[]},
              {"name":"b1c55e27-b94c-0006-2664-a66cb38b2ba3","size":2048,"what":"stray file","ours":true,"kind":"stray","role":"Left over: second copy under the same name (Drive allows that); the vault uses the other one. Nothing in the vault uses it; Clean Up moves it to the Drive trash.","files":[],"file_count":0,"deleted_count":0,"protects":[]}]}
            """#)
        render(InspectView(sample: inspect).environment(unlocked).frame(width: 700, height: 420), "inspect-other-vault", dir)
        render(InspectView(sample: inspect, select: 3).environment(unlocked).frame(width: 760, height: 620), "inspect-detail", dir)

        render(MainWindow().environment(locked).frame(width: 760, height: 520), "window-locked", dir)
        let two = AppModel(preview: .locked)
        two.vaults = [vault, VaultEntry(id: "5e0a71c4" + String(repeating: "0", count: 24), backend: "drive",
                                        createdAt: vault.createdAt + 86_400, isDefault: false, dir: "/tmp/b",
                                        quickUnlock: false, mounted: nil)]
        render(MainWindow().environment(two).frame(width: 760, height: 520), "window-locked-two", dir)
        render(MenuContent().environment(two), "menu-locked-two", dir)
        two.addingVault = true
        render(SetupView(previewStep: .choose).environment(two).frame(width: 760, height: 520), "setup-add-vault", dir)
        render(MainWindow().environment(setup).frame(width: 760, height: 520), "window-setup", dir)
        let fresh1 = AppModel(preview: .setup)
        render(MainWindow().environment(fresh1).frame(width: 900, height: 700), "window-first-run", dir)
        render(SetupView(previewStep: .drive, drive: DriveStatus(configured: true, signedIn: true, apiOff: true))
            .environment(fresh1).frame(width: 760, height: 420), "setup-drive-off", dir)
        render(GoogleGuide(chooseFile: {}, showsOtherWay: true).padding(20).frame(width: 680), "setup-guide-other", dir)
        render(GeneralSettings().environment(fresh1).frame(width: 520), "settings-general", dir)
        let kitWords = "apple river candle orbit maple stone violet ember lunar quiet tiger cloud piano frost amber delta harbor ivory jungle kettle lemon meadow noble olive"
        let sampleKit: InitReply = decode(#"{"vault_id":"\#(vault.id)","words":"\#(kitWords)","kit_text":"(sample)","version":1}"#)
        render(SetupView(previewStep: .create, passphrase: "Correct", confirm: "")
            .environment(setup).frame(width: 760, height: 560), "setup-create", dir)
        render(SetupView(previewStep: .kit, kit: sampleKit, savedKit: URL(fileURLWithPath: "/Volumes/USB/LockTight Recovery Kit.txt"))
            .environment(setup).frame(width: 760, height: 900), "setup-kit", dir)
        render(SetupView(previewStep: .recover, words: kitWords, importedKit: URL(fileURLWithPath: "/Volumes/USB/LockTight Recovery Kit.txt"))
            .environment(setup).frame(width: 760, height: 560), "setup-recover", dir)
        render(SetupView(forgotten: vault).environment(locked).frame(width: 760, height: 560), "forgot-passphrase", dir)
        render(DiffView(changes: sampleChanges(), summary: "1 renamed or moved, 2 added (4.77 MiB), 1 overwritten, 1 deleted (1.23 MiB)")
            .padding(20).frame(width: 700, height: 460), "diff", dir)
        let words = "apple river candle orbit maple stone violet ember lunar quiet tiger cloud piano frost amber delta harbor ivory jungle kettle lemon meadow noble olive"
        render(RecoveryKitPage(kit: decode(#"{"vault_id":"\#(vault.id)","words":"\#(words)","version":1}"#))
            .frame(width: 540, height: 720), "recovery-kit-print", dir)
        render(SettingsView().environment(unlocked), "settings", dir)
        render(Form { AutoUploadSettings() }.formStyle(.grouped).frame(width: 520).environment(unlocked),
               "settings-uploads", dir)

        // Uploads some time after the last change: nothing waits, and three changes wait.
        let after = AppModel(preview: .unlocked)
        after.vaults = [vault]
        after.mountpoint = "/Users/you/LockTight"
        after.settings.autoUploadsPausedUntil = nil
        after.settings.autoUploadWhen = .changes
        after.status = sampleStatus(job: "null", lastJob: "null", staged: 0)
        render(Form { AutoUploadSettings() }.formStyle(.grouped).frame(width: 520).environment(after),
               "settings-uploads-changes", dir)
        render(MenuContent().environment(after), "menu-changes-none", dir)
        after.status = sampleStatus(job: "null", lastJob: "null", staged: 3)
        after.pretendChanges(ago: 120)
        after.section = .changes
        render(MenuContent().environment(after), "menu-changes", dir)
        render(MainWindow().environment(after).frame(width: 900, height: 620), "window-changes", dir)
        render(Form { AutoUploadSettings() }.formStyle(.grouped).frame(width: 520).environment(after),
               "settings-uploads-changes-waiting", dir)
        after.settings.autoUploadWhen = .times

        // Recently Deleted with an item whose folder is deleted too, and Delete Vault with changes
        // that were never uploaded.
        let day = Int64(Date().timeIntervalSince1970) - 86_400
        let gone: DeletedReply = decode(#"{"items":[{"uid":3,"path":"/Taxes/2024/receipts.pdf","folder":false,"files":1,"bytes":1290000,"deleted_at":\#(day),"restore_first":{"path":"/Taxes/2024","uid":2,"deleted_at":\#(day + 7200)}},{"uid":2,"path":"/Taxes/2024","folder":true,"files":14,"bytes":88000000,"deleted_at":\#(day + 7200),"restore_first":null},{"uid":1,"path":"/story.txt","folder":false,"files":1,"bytes":2048,"deleted_at":\#(day),"restore_first":null}]}"#)
        render(DeletedView(sample: gone.items).environment(unlocked).frame(width: 760, height: 420), "deleted-items", dir)

        sharingPages(vault, dir)

        // Backups.
        let fresh = AppModel(preview: .locked, backups: BackupModel(preview: nil, sets: []))
        render(BackupsWindow().environment(fresh).frame(width: 760, height: 900), "backups-setup", dir)
        let waiting = AppModel(preview: .locked, backups: BackupModel(preview: sampleBackup(verified: false), sets: ["main"]))
        waiting.backups.newKeyFile = "/Users/you/Downloads/LockTight Backup Key.txt"
        render(BackupsWindow().environment(waiting).frame(width: 760, height: 1000), "backups-key-check", dir)
        render(NewKeySheet().environment(waiting), "backups-new-key", dir)
        render(KeyPassphraseSheet(key: .init(file: URL(fileURLWithPath: "/Volumes/USB/LockTight Backup Key.txt"),
                                             problem: "wrong passphrase, or the key file is damaged")).environment(waiting),
               "backups-key-passphrase", dir)
        for problem in ["relative", "missing", "empty", "delete", "unread"] {
            let lost = AppModel(preview: .locked, backups: BackupModel(preview: sampleBackup(verified: true, problem: problem), sets: ["main"]))
            render(BackupsWindow().environment(lost).frame(width: 760, height: 700), "backups-\(problem)", dir)
        }
        let broken = AppModel(preview: .locked, backups: BackupModel(preview: nil, sets: ["main"], unreadable:
            "this Mac's settings for the backup 'main' cannot be used (backup.json is damaged), so it cannot go on. What it has made stays where it is and can be restored with your backup key file. To back up again, use Forget (`locktight backup forget`, or Stop Backing Up This Mac in the app), then set up a new backup"))
        render(BackupsWindow().environment(broken).frame(width: 760, height: 420), "backups-unreadable", dir)
        render(MenuContent().environment(broken), "menu-backup-unreadable", dir)
        let going = AppModel(preview: .unlocked, backups: BackupModel(preview: sampleBackup(verified: true), sets: ["main"]))
        going.backups.running = true
        going.backups.progress = decode(#"{"event":"progress","phase":"uploading","bytes_read":1288490188,"total_bytes":4294967296,"bytes_uploaded":805306368,"bytes_downloaded":0,"files_done":812,"total_files":3104,"can_pause":true,"pausing":false,"paused":false,"stopping":false}"#)
        render(BackupsWindow().environment(going).frame(width: 760, height: 1050), "backups-running", dir)
        render(MenuContent().environment(going), "menu-backup-running", dir)
        going.backups.running = false
        render(MenuContent().environment(going), "menu-with-backup", dir)
        let restoring = AppModel(preview: .setup, backups: BackupModel(preview: nil, sets: []))
        render(RestoreSheet().environment(restoring), "backups-restore", dir)
        print("wrote snapshots to \(dir.path)")
    }

    /// A vault whose disk is lost or that another Mac deleted, and the questions before it is removed.
    private static func removalPages(_ vault: VaultEntry, _ dir: URL) {
        let onDisk = VaultEntry(id: vault.id, backend: "local:/Volumes/Backup Disk", createdAt: 0, isDefault: true,
                                dir: "/tmp", quickUnlock: false, mounted: nil, name: "Family photos")
        for (v, status, said, name) in [
            (onDisk, CLIResult.storageGoneStatus, "the folder /Volumes/Backup Disk/LockTight is not there. If it is on a disk or a server, connect that and try again", "disk-gone"),
            (vault, CLIResult.vaultGoneStatus, "Google Drive holds no file of this vault any more. Maybe another Mac deleted the vault, the LockTight folder was emptied, moved or deleted, or this is another Google account than before. Nothing was changed on this Mac. If the files are still in the Drive trash, put them back and try again", "vault-gone"),
        ] {
            let model = AppModel(preview: .locked)
            model.vaults = [v]
            model.stopped = .init(vault: v.id, status: status, said: said)
            render(MainWindow().environment(model).frame(width: 900, height: 680), "window-\(name)", dir)
            render(MenuContent().environment(model), "menu-\(name)", dir)
            render(RemoveVaultSheet(vault: v, shown: .constant(true)).environment(model), "remove-\(name)", dir)
        }
        let out = AppModel(preview: .locked)
        out.vaults = [vault]
        out.googleSignedOut = true
        render(RemoveVaultSheet(vault: vault, shown: .constant(true)).environment(out), "remove-signed-out", dir)
        let model = AppModel(preview: .locked)
        model.vaults = [onDisk]
        model.removing = "Copying files to “Files from \(vault.shortId)”…"
        render(MainWindow().environment(model).frame(width: 900, height: 620), "window-removing", dir)
        render(MenuContent().environment(model), "menu-removing", dir)

        func left(_ parts: String...) -> OnlyHereReply {
            var all = ["\"items\":[]", "\"bytes\":0", "\"unfinished_upload\":false", "\"saved\":false", "\"files\":[]",
                       "\"file_count\":0", "\"file_bytes\":0", "\"list_damaged\":false", "\"failed\":[]", "\"failed_count\":0"]
            for p in parts { all.removeAll { $0.prefix { $0 != ":" } == p.prefix { $0 != ":" } } }
            return decode("{" + (all + parts).joined(separator: ",") + "}")
        }
        let changes = #""items":[{"path":"/Letters/draft.pages","what":"new","size":240000,"text":"New: /Letters/draft.pages (234 KiB)"},{"path":"/Taxes/2024.xlsx","what":"edited","size":88000,"text":"Edited: /Taxes/2024.xlsx (86 KiB)"}]"#
        let files = #""files":[{"path":"/Photos/2023/beach.heic","size":2400000},{"path":"/Photos/2023/birthday.mov","size":188000000}]"#
        let failed = #""failed":[{"path":"/Photos/2023/birthday.mov","why":"a part of it is damaged on this Mac"}]"#
        func ask(_ kind: Removal.Kind, _ v: VaultEntry, _ q: Removal.Question, _ name: String, problem: String? = nil) {
            let r = Removal(kind, v, passphrase: kind == .delete ? "x" : nil).asking(q, problem: problem)
            render(RemovalQuestionSheet(removal: r).environment(model), name, dir)
        }
        ask(.delete, vault, .onlyHere(left(changes, #""bytes":328000"#, #""unfinished_upload":true"#)), "delete-unsent")
        ask(.delete, vault, .noList, "delete-no-list")
        ask(.remove, onDisk, .onlyHere(left(changes, #""bytes":328000"#, files, #""file_count":412"#, #""file_bytes":9400000000"#)),
            "remove-only-here", problem: "wrong passphrase")
        ask(.remove, onDisk, .onlyHere(left(changes, #""bytes":328000"#, #""list_damaged":true"#)), "remove-list-damaged")
        ask(.remove, onDisk, .onlyHere(left(failed, #""failed_count":1"#, #""saved":true"#)), "remove-failed")
        ask(.remove, vault, .passphrase, "remove-whose-files")
    }

    /// Local sharing: before the first folder, in use, limited, and with settings that are damaged.
    private static func sharingPages(_ vault: VaultEntry, _ dir: URL) {
        func model(_ state: SharingState?, _ devices: [ShareDevice] = [], _ sum: SharingSummary? = nil) -> AppModel {
            let m = AppModel(preview: .unlocked)
            m.vaults = [vault]
            m.mountpoint = "/Users/you/LockTight"
            m.section = .sharing
            m.unlockedAt = Date().addingTimeInterval(-600)
            m.status = sampleStatus(job: "null", lastJob: "null", staged: 0)
            m.status?.sharing = sum
            m.sharing.state = state
            m.sharing.devices = ShareDevices(items: devices)
            m.sharing.names = ["en0": "Wi-Fi", "en7": "USB 10/100/1000 LAN"]
            return m
        }
        let now = Int64(Date().timeIntervalSince1970)
        let wifi = ShareNetwork(interface: "en0", kind: .lan, addresses: [
            .init(ip: "192.168.1.20", network: "192.168.1.0/24"),
            .init(ip: "fd12:3456:789a:1::12", network: "fd12:3456:789a:1::/64")])
        let tail = ShareNetwork(interface: "utun4", kind: .tailscale, addresses: [.init(ip: "100.70.12.5", network: "100.64.0.0/10")])
        let vm = ShareNetwork(interface: "bridge100", kind: .virtual, used: false,
                              addresses: [.init(ip: "192.168.64.1", network: "192.168.64.0/24")])
        let photos = Share(id: "1", slug: "photos-2026", rootPath: "/Photos/2026", mode: .readOnly, username: "photos-2026")
        let work = Share(id: "2", slug: "work", rootPath: "/Work/Projects", mode: .readWrite, username: "work")
        let inbox = Share(id: "3", slug: "inbox", rootPath: "/Inbox", mode: .dropBox, username: "inbox", enabled: false,
                          disabledReason: "Its folder /Inbox was moved, renamed or deleted. Choose the folder again under Edit, or remove it here.")
        var on = SharingState(on: true, shares: [photos, work, inbox], networks: [wifi, tail, vm])
        on.hostName = "my-mac.local"
        on.allowlist = ["192.168.1.31", "100.64.0.0/10", "fd7a:115c:a1e0::/48"]
        on.blocklist = ["192.168.1.77"]
        let pairs = (0..<32).map { String(format: "%02X", ($0 * 37 + 11) % 256) }.joined(separator: ":")
        on.certificate = ShareCertificate(fingerprint: pairs, createdAt: now - 86_400, expiresAt: now + 800 * 86_400)
        let devices = [
            ShareDevice(ip: "192.168.1.31", activeConnections: 2, attemptCount: 48, lastSeen: now - 5, lastOutcome: .allowed, events: [
                .init(timestamp: now - 5, shareSlug: "photos-2026", method: "GET", outcome: .allowed),
                .init(timestamp: now - 65, shareSlug: "photos-2026", method: "PROPFIND", outcome: .allowed),
                .init(timestamp: now - 70, outcome: .connected)], allowed: true),
            ShareDevice(ip: "192.168.1.44", attemptCount: 3, lastSeen: now - 130, lastOutcome: .notAllowed, allowed: false),
            ShareDevice(ip: "100.70.12.9", network: .vpn, attemptCount: 5, lastSeen: now - 900, lastOutcome: .wrongLogin, allowed: true),
            ShareDevice(ip: "fe80::1c2d:3e4f:5a6b:7c8d", network: .ipv6Local, attemptCount: 1, lastSeen: now - 4000, lastOutcome: .noTls, allowed: true),
            ShareDevice(ip: "192.168.1.52", attemptCount: 2, lastSeen: now - 4200, lastOutcome: .oldTls, allowed: true),
            ShareDevice(ip: "192.168.1.77", attemptCount: 212, lastSeen: now - 8000, lastOutcome: .blocked, allowed: false, blocked: true),
        ]
        let sum = SharingSummary(on: true, shares: 2, clients: 1, waiting: 1)

        let empty = model(SharingState())
        render(MainWindow().environment(empty).frame(width: 900, height: 620), "window-sharing-empty", dir)
        let busy = model(on, devices, sum)
        busy.sharing.query.expandIp = "192.168.1.31"
        render(MainWindow().environment(busy).frame(width: 900, height: 620), "window-sharing", dir)
        render(SharingView().environment(busy).frame(width: 690, height: 1900), "sharing-page", dir)
        render(SharingView().environment(busy).background(Color(nsColor: .windowBackgroundColor)).frame(width: 690, height: 1900),
               "sharing-page-dark", dir, dark: true)
        render(MenuContent().environment(busy), "menu-sharing", dir)
        render(ShareSheet(share: nil, folder: "/Photos/2026").environment(empty), "sharing-new", dir)
        render(ShareSheet(share: nil).environment(empty), "sharing-new-empty", dir)
        render(ConnectSheet(share: photos, password: "sample").environment(busy), "sharing-connect-phone", dir)
        render(ConnectSheet(share: work, password: "sample", device: .mac).environment(busy), "sharing-connect-mac", dir)
        render(ConnectSheet(share: inbox, password: "sample", device: .mac).environment(busy), "sharing-connect-mac-upload", dir)
        render(ConnectSheet(share: photos, password: "sample").environment(model(on, [], sum)), "sharing-connect-wait", dir)
        render(ConnectSheet(share: work, password: "sample", device: .linux).environment(busy), "sharing-connect-linux", dir)
        render(OlderEncryptionInfo(), "sharing-older-info", dir)
        render(OlderEncryptionInfo().background(Color(nsColor: .windowBackgroundColor)), "sharing-older-info-dark", dir, dark: true)
        var older = on
        older.allowTls12 = true
        render(ConnectSheet(share: work, password: "sample", device: .mac).environment(model(older, devices, sum)), "sharing-connect-finder", dir)
        render(ConnectSheet(share: inbox, password: "sample", device: .mac).environment(model(older, devices, sum)), "sharing-connect-finder-upload", dir)
        let walled = model(on, [], sum)
        walled.sharing.firewallBlocks = true
        render(MainWindow().environment(walled).frame(width: 900, height: 620), "window-sharing-firewall", dir)
        render(ConnectSheet(share: photos, password: "sample").environment(walled), "sharing-connect-firewall", dir)

        // Off by itself, chosen connections, a new address, and another Mac is the writer.
        var off = on
        off.on = false
        off.notice = "Sharing was turned off, because no device used it for 1 hour."
        off.bindInterfaces = ["en0", "en9"]
        off.networks[1].used = false
        off.networks[0].addresses[1].error = "The port is used by another program."
        off.aclMode = .blocklist
        off.advertiseBonjour = true
        off.bonjourProblem = "macOS does not let LockTight announce itself. Allow it in System Settings, under Privacy & Security, Local Network."
        off.certificate?.missing = ["192.168.1.20"]
        off.allowTls12 = nil // From an earlier helper.
        let limited = model(off, [], SharingSummary(on: false, shares: 2, notice: true))
        limited.status?.thisMacWrites = false
        limited.settings.autoLockMinutes = nil
        render(SharingView().environment(limited).frame(width: 690, height: 1900), "sharing-limited", dir)
        render(MenuContent().environment(limited), "menu-sharing-off", dir)
        render(ConnectSheet(share: inbox, password: "sample").environment(limited), "sharing-connect-off", dir)
        limited.settings.autoLockMinutes = 60
        var broken = SharingState()
        broken.unreadable = "The settings for sharing on this Mac are damaged."
        render(MainWindow().environment(model(broken)).frame(width: 900, height: 620), "window-sharing-unreadable", dir)
    }

    static func render<V: View>(_ view: V, _ name: String, _ dir: URL, dark: Bool = false) {
        if let only, !name.contains(only) { return }
        // The window's appearance, not only SwiftUI's color scheme, decides system colors such
        // as the window background, so a dark snapshot needs a dark window too.
        let look = NSAppearance(named: dark ? .darkAqua : .aqua)
        let host = NSHostingView(rootView: view.environment(\.colorScheme, dark ? .dark : .light))
        host.appearance = look
        let size = host.fittingSize
        let rect = NSRect(origin: .zero, size: NSSize(width: max(size.width, 200), height: max(size.height, 100)))
        let win = NSWindow(contentRect: rect, styleMask: [.borderless], backing: .buffered, defer: false)
        win.appearance = look
        win.contentView = host
        host.frame = rect
        // Let SwiftUI lay out and run `.task`s once.
        RunLoop.main.run(until: Date().addingTimeInterval(0.4))
        host.layoutSubtreeIfNeeded()
        guard let rep = host.bitmapImageRepForCachingDisplay(in: host.bounds) else { return }
        host.cacheDisplay(in: host.bounds, to: rep)
        if let png = rep.representation(using: .png, properties: [:]) {
            try? png.write(to: dir.appendingPathComponent(name + ".png"))
        }
    }

    static func decode<T: Decodable>(_ json: String) -> T {
        do {
            return try LT.decoder.decode(T.self, from: Data(json.utf8))
        } catch {
            fatalError("snapshot sample: \(error)")
        }
    }

    /// `job` and `lastJob` are JSON (or "null").
    static func sampleStatus(job: String, lastJob: String, staged: Int) -> MountStatus {
        decode("""
        {"mountpoint":"/Users/you/LockTight","mode":"normal","downloads_at_once":4,"uploads_at_once":2,"zip_folders":true,"vault_version":42,
         "staged_items":\(staged),"staged_bytes":\(staged * 1_500_000),"local_only_items":0,
         "committing":false,"job":\(job),"last_job":\(lastJob),
         "ram":{"bytes":314572800,"cap":1073741824,"entries":70,"hits":900,"misses":80},
         "ssd":{"bytes":3221225472,"cap":10737418240,"pages":900,"pinned_pages":200,
                "pinned_bytes":838860800,"hits":5000,"misses":300},
         "transfer":{"bytes_downloaded":2147483648,"requests":812,"prefetched_pages":90}}
        """)
    }

    /// `problem`: what is wrong with the place of the backup, or "delete" for one half deleted.
    static func sampleBackup(verified: Bool, problem: String? = nil) -> BackupStatus {
        let now = Int64(Date().timeIntervalSince1970)
        let versions = verified
            ? #"[{"version":12,"created_at":\#(now - 86_400),"files":3104,"bytes":4294967296,"pinned":false},{"version":11,"created_at":\#(now - 8 * 86_400),"files":3090,"bytes":4280000000,"pinned":false},{"version":7,"created_at":\#(now - 40 * 86_400),"files":2950,"bytes":4100000000,"pinned":true}]"#
            : "[]"
        return decode("""
        {"set":"main","backup_id":"2JMM-GRSZ","target":"\(problem == nil || problem == "delete" || problem == "unread" ? "drive" : "local:/Volumes/Backup Disk/Mac")","folders":["/Users/you/Documents","/Users/you/Pictures/Scans"],
         "excludes":[".DS_Store","._*","node_modules","Caches",".cache","*.tmp"],"schedule":"weekly","versions":\(versions),
         "blobs":\(verified ? 19 : 0),"stored_bytes":\(verified ? 5100273664 : 0),
         "last_run":\(verified ? #"{"started_at":\#(now - 86_400),"finished_at":\#(now - 85_000),"ok":true,"message":"version 12: 3104 files, 41 uploaded","version":12}"# : "null"),
         "last_success_at":\(verified ? String(now - 86_400) : "null"),
         "key_saved_path":"/Users/you/Downloads/LockTight Backup Key.txt","key_verified_at":\(verified ? String(now - 30 * 86_400) : "null"),
         "needs_key_check":\(!verified),"key_check_due":false,
         "target_problem":\(problem.map { ["delete", "unread"].contains($0) ? "null" : "\"\($0)\"" } ?? "null"),"delete_pending":\(problem == "delete"),
         \(problem != "unread" ? "" : #""unknown_versions":[14,15],"unknown_until":\#(now + 29 * 86_400),"unread":[{"path":"Scans","place":"/Volumes/Photos/Scans","why":"it is not there","copy_from":\#(now - 8 * 86_400)}],"old_backups":[{"backup_id":"8QWE-ZXCV","versions":[[11,\#(now - 8 * 86_400)]],"only_there":212,"examples":["/Volumes/Photos/Scans/1998/a.tiff"],"why":"the new one could not read /Volumes/Photos/Scans, and 212 files are only in the old one"}],"#)
         "key_copy_in_downloads":\(verified ? #""/Users/you/Downloads/LockTight Backup Key.txt""# : "null")}
        """)
    }

    static let sampleCheckResult = """
        {"kind":"check","ok":true,"message":"done","finished":1,"data":
        {"finished":true,"clean":false,"report":{"complete":true,"sample":null,"catalog_version":42,
        "objects_checked":61,"bytes_downloaded":16106127360,"damaged_blobs":[{"blob":"7f3a09c2e1d4b5a6","missing":false,"bad_header":false,"bad_frames":[3,4]}],
        "damaged_parity":[],"files_verified":1840,"files_bad":[],"files_affected":["/Photos/2024/IMG_0412.HEIC","/Taxes/2023.pdf"],
        "files_unverified":0,"stripes_compared":2,"notes":["Parity can rebuild the damaged blob: run Repair."],"control_problems":[]}}}
        """

    static func sampleChanges() -> ChangeSet {
        decode("""
        {"operation":"commit","renamed":[{"from":"/photos/pic.raw","to":"/new/pic-moved.raw"}],
         "added":[{"path":"/new/new.bin","size":5000000,"sha512":null},{"path":"/new/link","size":18,"sha512":null}],
         "overwritten":[{"path":"/docs/readme.txt","old_size":21,"new_size":26,"old_sha512":null,"new_sha512":null}],
         "deleted":[{"path":"/docs/sub/numbers.txt","size":1290000,"sha512":null}],
         "attrs_changed":["/docs/plan.pages"],"left_out":[{"path":"/private/locked.key","reason":"permission denied"}],
         "dirs_created":["/new"],"notes":["6 macOS helper files (such as .DS_Store) stay on this Mac only"]}
        """)
    }
}
