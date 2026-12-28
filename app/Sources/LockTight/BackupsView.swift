import AppKit
import LockTightKit
import SwiftUI

/// The Backups window: set up, check the key file, back up, see versions, restore.
struct BackupsWindow: View {
    @Environment(AppModel.self) private var model
    /// Shown as a page of the main window: no minimum size (it would stretch the split view).
    var embedded = false

    var backups: BackupModel { model.backups }

    var body: some View {
        @Bindable var b = model.backups
        Group {
            if !backups.loaded {
                ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if backups.hasBackup {
                BackupStatusView()
            } else {
                BackupSetupView()
            }
        }
        .safeAreaInset(edge: .bottom) {
            if let bn = backups.banner {
                BannerView(banner: bn) { backups.banner = nil }.padding(10)
            }
        }
        .sheet(isPresented: $b.showRestore) {
            RestoreSheet().environment(model)
        }
        .sheet(item: $b.lockedKey) { k in
            KeyPassphraseSheet(key: k).environment(model)
        }
        .frame(minWidth: embedded ? 0 : 680, minHeight: embedded ? 0 : 560)
        .task { await backups.refresh() }
    }
}

enum Pick {
    static func folders(prompt: String, message: String, multiple: Bool = true, start: URL? = nil) -> [URL] {
        let p = NSOpenPanel()
        p.canChooseFiles = false
        p.canChooseDirectories = true
        p.canCreateDirectories = true
        p.allowsMultipleSelection = multiple
        p.prompt = prompt
        p.message = message
        p.directoryURL = start
        NSApp.activate(ignoringOtherApps: true)
        return p.runModal() == .OK ? p.urls : []
    }

    static func file(prompt: String, message: String, start: URL? = nil) -> URL? {
        let p = NSOpenPanel()
        p.canChooseFiles = true
        p.canChooseDirectories = false
        p.allowedContentTypes = [.plainText]
        p.prompt = prompt
        p.message = message
        p.directoryURL = start ?? URL(fileURLWithPath: "/Volumes")
        NSApp.activate(ignoringOtherApps: true)
        return p.runModal() == .OK ? p.url : nil
    }

    static var downloads: URL {
        FileManager.default.urls(for: .downloadsDirectory, in: .userDomainMask)[0]
    }
}

// MARK: Setup

struct BackupSetupView: View {
    @Environment(AppModel.self) private var model
    @State private var folders: [URL] = [
        FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Documents"),
    ]
    @State private var toDisk = false
    @State private var disk: URL?
    @State private var key = NewKeyFile()

    var backups: BackupModel { model.backups }

    var body: some View {
        Group {
            Page(title: "Back up folders on this Mac",
                 subtitle: "Encrypted on this Mac, then uploaded. Backups have their own key file, separate from your vault's 24 words: keep it on a USB drive. Two versions are kept (this week's and last week's), and every run spot-checks part of the backup.", symbol: Section.backups.symbol, tint: Section.backups.tint) {
                Card("Folders to back up", tint: .lavender) {
                    VStack(alignment: .leading, spacing: 6) {
                        ForEach(folders, id: \.self) { f in
                            HStack {
                                Image(systemName: "folder")
                                Text(f.path).lineLimit(1).truncationMode(.middle)
                                Spacer()
                                Button {
                                    folders.removeAll { $0 == f }
                                } label: { Image(systemName: "minus.circle") }
                                .buttonStyle(.borderless)
                                .help("Don't back up this folder")
                            }
                        }
                        Button("Add Folder…") {
                            for u in Pick.folders(prompt: "Back Up", message: "Choose folders to back up") where !folders.contains(u) {
                                folders.append(u)
                            }
                        }
                        Text("Caches, node_modules, .DS_Store and similar clutter are skipped.")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                    .padding(4)
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                Card("Where backups go", tint: .lavender) {
                    VStack(alignment: .leading, spacing: 6) {
                        Picker("", selection: $toDisk) {
                            Text("Google Drive (My Drive/LockTight, next to your vault)").tag(false)
                            Text("A folder on a disk").tag(true)
                        }
                        .pickerStyle(.radioGroup)
                        .labelsHidden()
                        if toDisk {
                            HStack {
                                Text(disk?.path ?? "No folder chosen").foregroundStyle(disk == nil ? .secondary : .primary)
                                    .lineLimit(1).truncationMode(.middle)
                                Button("Choose…") {
                                    disk = Pick.folders(prompt: "Use", message: "Choose a folder on the backup disk",
                                                        multiple: false, start: URL(fileURLWithPath: "/Volumes")).first
                                }
                            }
                        }
                    }
                    .padding(4)
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                Card("The key file", tint: .lavender) {
                    NewKeyFileFields(key: $key)
                }
                HStack {
                    Button("Restore from a Backup…") { backups.showRestore = true }
                    Spacer()
                    if backups.busy { ProgressView().controlSize(.small) }
                    Button("Set Up Backup") { setUp() }
                        .buttonStyle(.borderedProminent)
                        .disabled(!ready || backups.busy)
                }
            }
        }
    }

    var ready: Bool {
        !folders.isEmpty && (!toDisk || disk != nil) && key.isReady
    }

    func setUp() {
        let target = toDisk ? "local:\(disk!.path)" : "drive"
        Task {
            _ = await backups.setUp(folders: folders, target: target, keyFolder: key.folder,
                                    passphrase: key.secret, allowSynced: key.allowSynced)
        }
    }
}

// MARK: The key file

/// Where a new key file goes, and whether it gets a passphrase of its own.
struct NewKeyFile {
    var folder = Pick.downloads
    var usePassphrase = false
    var passphrase = ""
    var confirm = ""
    var allowSynced = false

    var isReady: Bool { !usePassphrase || passphraseProblem(passphrase, confirm: confirm) == nil }
    var secret: String? { usePassphrase ? passphrase : nil }
}

struct NewKeyFileFields: View {
    @Environment(AppModel.self) private var model
    @Binding var key: NewKeyFile

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text("Save it to")
                Text(key.folder.path).lineLimit(1).truncationMode(.middle).foregroundStyle(.secondary)
                Button("Change…") {
                    if let u = Pick.folders(prompt: "Save Here", message: "Where to save the key file (a USB drive is best)",
                                            multiple: false, start: URL(fileURLWithPath: "/Volumes")).first {
                        key.folder = u
                    }
                }
            }
            Text("You'll move it to a USB drive and check it from there before the first backup. Without it nobody, including you, can open the backups.")
                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            Toggle("Also protect the key file with a passphrase", isOn: $key.usePassphrase)
            if key.usePassphrase {
                SecureField("Passphrase", text: $key.passphrase).frame(width: 280)
                SecureField("Repeat passphrase", text: $key.confirm).frame(width: 280)
                PassphraseChecklist(passphrase: key.passphrase, confirm: key.confirm)
            }
            if let bn = model.backups.banner, bn.isError, bn.text.contains("synced") {
                Toggle("Save it in that synced folder anyway", isOn: $key.allowSynced)
            }
        }
        .padding(4)
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

/// For a lost key file, while this Mac still works.
struct NewKeySheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var key = NewKeyFile()

    var backups: BackupModel { model.backups }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Make a new backup key").font(.title2.weight(.semibold))
            Text("Use this if the key file is lost and this Mac still works. The next backup uploads everything again under the new key. The backup made with the old key goes to the trash once the new one has every file of it that is still on this Mac, so connect all disks that are backed up.")
                .fixedSize(horizontal: false, vertical: true)
            Card("The new key file", tint: .lavender) { NewKeyFileFields(key: $key) }
            if let bn = backups.banner, bn.isError {
                Label(bn.text, systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                Spacer()
                if backups.busy { ProgressView().controlSize(.small) }
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Make a New Key") {
                    Task {
                        if await backups.newKey(keyFolder: key.folder, passphrase: key.secret,
                                                allowSynced: key.allowSynced) { dismiss() }
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(!key.isReady || backups.busy)
            }
        }
        .padding(20)
        .frame(width: 560)
        .onAppear { backups.banner = nil } // an earlier message does not belong here
    }
}

/// Asks for the passphrase that a key file is protected with.
struct KeyPassphraseSheet: View {
    @Environment(AppModel.self) private var model
    let key: BackupModel.LockedKey
    @State private var passphrase = ""

    var backups: BackupModel { model.backups }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("This key file has a passphrase").font(.title3.weight(.semibold))
            Text("Type the passphrase that was chosen for \(key.file.lastPathComponent). It is not the vault's passphrase.")
                .fixedSize(horizontal: false, vertical: true)
            SecureField("The key file's passphrase", text: $passphrase).onSubmit(check)
            if let p = key.problem {
                Label(p, systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                Spacer()
                if backups.busy { ProgressView().controlSize(.small) }
                Button("Cancel") { backups.lockedKey = nil }.keyboardShortcut(.cancelAction)
                Button("Check Key File", action: check)
                    .buttonStyle(.borderedProminent)
                    .disabled(passphrase.isEmpty || backups.busy)
            }
        }
        .padding(20)
        .frame(width: 440)
    }

    func check() {
        guard !passphrase.isEmpty, !backups.busy else { return }
        Task { await backups.verifyKey(key.file, passphrase: passphrase) }
    }
}

// MARK: Status

struct BackupStatusView: View {
    @Environment(AppModel.self) private var model
    @State private var newExclude = ""
    @State private var confirmForget = false
    @State private var confirmReplace = false
    @State private var confirmDelete = false
    @State private var makeNewKey = false
    @State private var confirmDeleteOld = false
    @State private var compareContents = false
    /// The place chosen for a new backup, until that is confirmed.
    @State private var newPlace: String?

    var backups: BackupModel { model.backups }

    var body: some View {
        Group {
            Page(title: "Backups", symbol: Section.backups.symbol, tint: Section.backups.tint, showsSignIn: true) {
                if let s = backups.status {
                    if s.needsKeyCheck {
                        KeyCheckCard(status: s)
                    } else {
                        keyReminders(s)
                    }
                    placeCard(s)
                    unreadCard(s)
                    unknownCard(s)
                    oldBackupCard(s)
                    runBox(s)
                    versionsBox(s)
                    settingsBox(s)
                    HStack {
                        Button("Restore Files…") { backups.showRestore = true }
                        Spacer()
                        Menu("More") {
                            Button("Verify Key File…") { verify() }
                            Button("Make a New Backup Key…") { makeNewKey = true }
                            Divider()
                            Button("Stop Backing Up This Mac…") { confirmForget = true }
                            Button("Delete This Backup…", role: .destructive) { confirmDelete = true }
                        }
                        .fixedSize()
                    }
                } else if let why = backups.unreadable {
                    unreadableCard(why)
                }
            }
        }
        .confirmationDialog("Set up a new backup?", isPresented: $confirmReplace) {
            Button("Forget the Damaged One") { Task { await backups.forget() } }
        } message: {
            Text("The backups already made stay where they are, and their key file can still restore them. You then set up a new backup with a key file of its own.")
        }
        .confirmationDialog("Stop backing up this Mac?", isPresented: $confirmForget) {
            Button("Stop Backing Up", role: .destructive) { Task { await backups.forget() } }
        } message: {
            Text("The backups already made stay where they are, and the key file can still restore them. Nothing is deleted.")
        }
        .confirmationDialog("Delete this backup?", isPresented: $confirmDelete) {
            Button("Move Backup to Trash", role: .destructive) { Task { await backups.deleteBackup() } }
        } message: {
            Text("Every version of this backup moves to the trash and this Mac stops backing up. Your vault, other backups and your own files are not touched. \(backups.trash.about) After that the key file can't restore this backup.")
        }
        .confirmationDialog("Begin a new backup?", isPresented: Binding(
            get: { newPlace != nil }, set: { if !$0 { newPlace = nil } }
        ), presenting: newPlace) { place in
            Button("Begin a New Backup") { Task { await backups.setTarget(place, startAgain: true) } }
        } message: { place in
            Text("The next backup uploads everything again to \(place == "drive" ? "this Google Drive" : String(place.dropFirst("local:".count))), with the same key file. What is in the old place stays there, but this Mac does not use it any more.")
        }
        .sheet(isPresented: $makeNewKey) { NewKeySheet().environment(model) }
        .confirmationDialog("Give up the old backup?", isPresented: $confirmDeleteOld) {
            Button("Move Old Backup to Trash", role: .destructive) { Task { await backups.deleteOldBackup() } }
        } message: {
            Text((backups.status?.oldBackups ?? []).map(\.loss).joined(separator: "\n")
                + "\n\(backups.trash.about) After that nobody can get these files back from it.")
        }
    }

    /// Without its settings a backup cannot go on, but nothing it has made is lost.
    func unreadableCard(_ why: String) -> some View {
        Card(tint: .rose) {
            VStack(alignment: .leading, spacing: 8) {
                Label("LockTight cannot read this backup's settings", systemImage: "exclamationmark.triangle").font(.headline)
                Text("This Mac cannot go on with the backup. The backups already made stay where they are, and your backup key file restores them. If Try Again does not help, set up a new backup.")
                    .font(.callout).fixedSize(horizontal: false, vertical: true)
                Text("Details: \(why)")
                    .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
                HStack {
                    Button("Restore Files…") { backups.showRestore = true }
                    Spacer()
                    Button("Try Again") { Task { await backups.refresh() } }
                    Button("Set Up a New Backup…") { confirmReplace = true }.buttonStyle(.borderedProminent)
                }
            }
            .padding(4).frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    /// Folders and files that the newest backup could not read.
    @ViewBuilder
    func unreadCard(_ s: BackupStatus) -> some View {
        if let l = s.unread, !l.isEmpty {
            Card(tint: .peach) {
                VStack(alignment: .leading, spacing: 6) {
                    Label("The last backup could not read everything", systemImage: "folder.badge.questionmark").font(.headline)
                    ForEach(l.prefix(6)) { u in
                        Text(u.text).font(.callout).fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
                    }
                    if l.count > 6 { Text("… and \(l.count - 6) more").font(.callout) }
                    Text("Connect the disk that they are on. If a folder is gone for good, remove it from the list below.")
                        .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
                .padding(4).frame(maxWidth: .infinity, alignment: .leading)
            }
        }
    }

    /// Versions that another state of this Mac has made.
    @ViewBuilder
    func unknownCard(_ s: BackupStatus) -> some View {
        if let l = s.unknownVersions, !l.isEmpty, let until = s.unknownUntil {
            let which = l.count == 1 ? "version \(l[0])" : "versions \(l.map(String.init).joined(separator: ", "))"
            Card(tint: .peach) {
                VStack(alignment: .leading, spacing: 6) {
                    Label("Your backup may have newer files than this Mac", systemImage: "clock.arrow.circlepath").font(.headline)
                    Text("This Mac did not make \(which). That happens after a Mac was restored from an earlier state, with Time Machine for example, or when two Macs use the same backup.")
                        .font(.callout).fixedSize(horizontal: false, vertical: true)
                    Text("LockTight keeps \(l.count == 1 ? "it" : "them") until \(Date(timeIntervalSince1970: TimeInterval(until)).formatted(date: .long, time: .omitted)). To get newer files back, restore them into a new folder first.")
                        .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    HStack {
                        Spacer()
                        Button("Restore Files…") { backups.showRestore = true }
                            .disabled(backups.busy || backups.running)
                    }
                }
                .padding(4).frame(maxWidth: .infinity, alignment: .leading)
            }
        }
    }

    /// The backup made with an earlier key, for as long as it is kept.
    @ViewBuilder
    func oldBackupCard(_ s: BackupStatus) -> some View {
        if let l = s.oldBackups, !l.isEmpty {
            Card(tint: .lavender) {
                VStack(alignment: .leading, spacing: 6) {
                    Label("The backup made with your earlier key is still kept", systemImage: "key.horizontal").font(.headline)
                    ForEach(l) { o in
                        Text("\(o.backupId.map { "Backup ID \($0): " } ?? "")\(o.why).")
                            .font(.callout).fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
                    }
                    Text("Keep its key file: it still restores this backup. The backup goes to the trash by itself once the new one has everything.")
                        .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    HStack {
                        Spacer()
                        Button("Give Up the Old Backup…") { confirmDeleteOld = true }
                            .disabled(backups.busy || backups.running)
                    }
                }
                .padding(4).frame(maxWidth: .infinity, alignment: .leading)
            }
        }
    }

    func verify() {
        if let u = Pick.file(prompt: "Verify", message: "Choose the backup key file on its USB drive") {
            Task { await backups.verifyKey(u) }
        }
    }

    /// The backup cannot run where it is: what is wrong, and the ways out.
    @ViewBuilder
    func placeCard(_ s: BackupStatus) -> some View {
        if s.isHalfDeleted {
            Card(tint: .peach) {
                VStack(alignment: .leading, spacing: 8) {
                    Label("Deleting this backup is not finished", systemImage: "trash").font(.headline)
                    Text("Some of its files may still be in their place. No backup runs until the delete is finished.")
                        .fixedSize(horizontal: false, vertical: true)
                    HStack {
                        Spacer()
                        if !s.isDriveTarget { Button("Choose Where It Is Now…") { choosePlace() } }
                        Button("Delete Again…") { confirmDelete = true }.buttonStyle(.borderedProminent)
                    }
                }
                .padding(4)
            }
        } else if let p = s.placeProblem {
            Card(tint: p == .missing ? .lavender : .peach) {
                VStack(alignment: .leading, spacing: 8) {
                    Label(placeTitle(p, s), systemImage: "externaldrive.badge.questionmark").font(.headline)
                    Text(placeText(p, s)).fixedSize(horizontal: false, vertical: true)
                    HStack {
                        Spacer()
                        if backups.busy { ProgressView().controlSize(.small) }
                        if s.isDriveTarget {
                            Button("Start Again in This Google Drive…") { newPlace = "drive" }
                        } else {
                            Button("Start Again in an Empty Folder…") {
                                if let u = Pick.folders(prompt: "Use", message: "Choose an empty place for a new backup",
                                                        multiple: false, start: URL(fileURLWithPath: "/Volumes")).first {
                                    newPlace = "local:\(u.path)"
                                }
                            }
                            Button("Choose Where It Is Now…") { choosePlace() }.buttonStyle(.borderedProminent)
                        }
                    }
                    .disabled(backups.busy || backups.running)
                }
                .padding(4)
            }
        }
    }

    func placeTitle(_ p: BackupStatus.PlaceProblem, _ s: BackupStatus) -> String {
        switch p {
        case .uncertain: "Which folder is this backup in?"
        case .missing: "The backup's folder is not there"
        case .empty: s.isDriveTarget ? "This backup is not in this Google Drive" : "This backup is not in its folder"
        }
    }

    func placeText(_ p: BackupStatus.PlaceProblem, _ s: BackupStatus) -> String {
        switch p {
        case .uncertain:
            "Its place is on record as “\(s.targetLabel)”, which can mean another folder each time. No backup runs until you choose the folder."
        case .missing:
            "There is no LockTight folder in \(s.targetLabel). If it is on a disk or a server, connect that. If the folder was moved, choose where it is now."
        case .empty:
            s.isDriveTarget
                ? "The last backup found none of its files there and stopped. Check that you are signed in to the Google account that has them."
                : "\(s.targetLabel) holds none of this backup's files. If they are on a disk or a server, connect that. If the folder was moved, choose where it is now."
        }
    }

    func choosePlace() {
        if let u = Pick.folders(prompt: "Use", message: "Choose the folder holding the backup (the one containing LockTight)",
                                multiple: false, start: URL(fileURLWithPath: "/Volumes")).first {
            Task { await backups.setTarget("local:\(u.path)", startAgain: false) }
        }
    }

    @ViewBuilder
    func keyReminders(_ s: BackupStatus) -> some View {
        if let copy = s.keyCopyInDownloads {
            Card(tint: .lavender) {
                HStack {
                    Label("A copy of the key file is still at \(copy). Move it off this Mac.", systemImage: "key")
                        .fixedSize(horizontal: false, vertical: true)
                    Spacer()
                    Button("Move to Trash…") { backups.trashDownloadsCopy() }
                }
                .padding(4)
            }
        }
        if s.keyCheckDue {
            Card(tint: .lavender) {
                HStack {
                    Label("It's been a year since the key file was checked. USB drives can fade: plug it in and check it.",
                          systemImage: "calendar.badge.exclamationmark")
                        .fixedSize(horizontal: false, vertical: true)
                    Spacer()
                    Button("Verify Key File…") { verify() }
                }
                .padding(4)
            }
        }
    }

    func runBox(_ s: BackupStatus) -> some View {
        Card(tint: .lavender) {
            VStack(alignment: .leading, spacing: 8) {
                Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 6) {
                    GridRow {
                        Text("Backup ID").foregroundStyle(.secondary)
                        Text(s.backupId).font(.callout.monospaced()).textSelection(.enabled)
                    }
                    GridRow {
                        Text("Stored on").foregroundStyle(.secondary)
                        Text(s.targetLabel).lineLimit(1).truncationMode(.middle)
                    }
                    GridRow {
                        Text("Last backup").foregroundStyle(.secondary)
                        Text(lastLine(s))
                    }
                    if let n = backups.nextRun, !backups.running {
                        GridRow {
                            Text("Next").foregroundStyle(.secondary)
                            Text(n.timeIntervalSinceNow < 60 ? "as soon as this Mac is ready" : Fmt.date(n))
                        }
                    }
                }
                if let w = backups.waitingReason, !backups.running {
                    Text(w).font(.caption).foregroundStyle(.secondary)
                }
                if let t = model.autoUploadPauseText, !backups.running {
                    HStack {
                        Label("Scheduled backups are paused \(t).", systemImage: "pause.circle")
                            .foregroundStyle(Tint.peach.base)
                        Spacer()
                        AutoUploadPauseButton(compact: true)
                    }
                    .font(.callout)
                }
                if backups.running {
                    VStack(alignment: .leading, spacing: 4) {
                        if let l = backups.transferState.label {
                            Text(l).font(.callout.weight(.medium))
                                .foregroundStyle(backups.transferState == .paused ? Tint.peach.base : .secondary)
                        }
                        if let f = backups.progress?.fraction {
                            ProgressView(value: f)
                        } else {
                            ProgressView().progressViewStyle(.linear)
                        }
                        if let w = backups.progress?.wait { TransferWaitLabel(wait: w, patient: true) }
                        Text(backups.progress?.detail ?? "Starting…")
                            .font(.caption).foregroundStyle(.secondary).monospacedDigit()
                    }
                }
                if let r = backups.lastReport, !backups.running {
                    Text(r.summary).font(.caption).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    if !r.warnings.isEmpty {
                        VStack(alignment: .leading, spacing: 2) {
                            ForEach(r.warnings.prefix(5), id: \.self) { w in
                                Label(w, systemImage: "exclamationmark.triangle")
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                            if r.warnings.count > 5 { Text("… and \(r.warnings.count - 5) more") }
                        }
                        .font(.caption).foregroundStyle(Tint.peach.base)
                    }
                }
                if backups.running {
                    BackupControls()
                } else {
                    HStack(alignment: .top) {
                        VStack(alignment: .leading, spacing: 2) {
                            Toggle("Compare the contents of every file", isOn: $compareContents)
                            Text("Slower. Without this, a file that the disk damaged without changing its size or dates is taken as unchanged.")
                                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                        }
                        Spacer()
                        Button("Back Up Now") {
                            let all = compareContents
                            compareContents = false
                            Task { await backups.backUpNow(compareContents: all) }
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(s.needsKeyCheck || s.isHalfDeleted || s.placeProblem == .uncertain)
                    }
                }
            }
            .padding(4)
        }
    }

    func lastLine(_ s: BackupStatus) -> String {
        guard let r = s.lastRun else { return "never" }
        let when = Fmt.date(r.startedAt)
        if r.ok { return "\(when), finished" }
        if r.stopped == true { return "\(when), stopped before it finished" }
        return "\(when), failed: \(r.message)"
    }

    func versionsBox(_ s: BackupStatus) -> some View {
        Card("Versions", tint: .lavender) {
            if s.versions.isEmpty {
                Text("None yet.").foregroundStyle(.secondary).frame(maxWidth: .infinity, alignment: .leading).padding(4)
            } else {
                VStack(spacing: 0) {
                    ForEach(s.versions) { v in
                        HStack {
                            Text("\(v.version)").monospacedDigit().frame(width: 36, alignment: .trailing)
                            Text(Fmt.date(v.createdAt))
                            Text("\(v.files) files, \(Fmt.bytes(v.bytes))").foregroundStyle(.secondary)
                            Spacer()
                            if v.pinned {
                                Label("Kept", systemImage: "pin.fill").foregroundStyle(.secondary)
                                Button("Unpin") { Task { await backups.pin(nil) } }
                            } else if v.version != s.versions.first?.version {
                                let replaces = s.versions.contains { $0.pinned }
                                Button(replaces ? "Keep This One Instead" : "Keep This Version") {
                                    Task { await backups.pin(v.version) }
                                }
                                .help("Keep it beyond the usual two until you unpin it (one version can be kept)")
                            }
                        }
                        .padding(.vertical, 4)
                        Divider()
                    }
                    Text("\(s.blobs) blob\(s.blobs == 1 ? "" : "s"), \(Fmt.bytes(s.storedBytes)) stored")
                        .font(.caption).foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, alignment: .trailing).padding(.top, 4)
                }
                .padding(4)
            }
        }
    }

    func settingsBox(_ s: BackupStatus) -> some View {
        Card("What and when", tint: .lavender) {
            VStack(alignment: .leading, spacing: 8) {
                ForEach(s.folders, id: \.self) { f in
                    HStack {
                        Image(systemName: "folder")
                        Text(f).lineLimit(1).truncationMode(.middle)
                        Spacer()
                        if s.folders.count > 1 {
                            Button {
                                Task { await backups.change(removeFolders: [f]) }
                            } label: { Image(systemName: "minus.circle") }
                            .buttonStyle(.borderless)
                        }
                    }
                }
                Button("Add Folder…") {
                    let urls = Pick.folders(prompt: "Back Up", message: "Choose folders to back up")
                    if !urls.isEmpty { Task { await backups.change(addFolders: urls) } }
                }
                Divider()
                Picker("Schedule", selection: Binding(
                    get: { s.schedule },
                    set: { v in Task { await backups.change(schedule: v) } }
                )) {
                    Text("Weekly (Sundays at 3:00)").tag("weekly")
                    Text("Daily (at 3:00)").tag("daily")
                }
                .frame(width: 320)
                Text("A missed time runs when the Mac is next awake, on mains power and on an ordinary network (not a phone hotspot).")
                    .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                LoginHint(what: "Scheduled backups")
                Divider()
                Text("Skipped names").font(.callout)
                FlowTags(tags: s.excludes) { t in Task { await backups.change(removeExcludes: [t]) } }
                HStack {
                    TextField("Add a name to skip (* matches anything)", text: $newExclude)
                        .frame(width: 280)
                        .onSubmit(addExclude)
                    Button("Add", action: addExclude).disabled(newExclude.trimmingCharacters(in: .whitespaces).isEmpty)
                }
            }
            .padding(4)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    func addExclude() {
        let t = newExclude.trimmingCharacters(in: .whitespaces)
        guard !t.isEmpty else { return }
        newExclude = ""
        Task { await backups.change(addExcludes: [t]) }
    }
}

/// Small removable tags, wrapped over lines.
struct FlowTags: View {
    let tags: [String]
    var remove: (String) -> Void

    var body: some View {
        let rows = stride(from: 0, to: tags.count, by: 5).map { Array(tags[$0..<min($0 + 5, tags.count)]) }
        VStack(alignment: .leading, spacing: 4) {
            ForEach(rows, id: \.self) { row in
                HStack(spacing: 4) {
                    ForEach(row, id: \.self) { t in
                        HStack(spacing: 2) {
                            Text(t).font(.caption.monospaced())
                            Button { remove(t) } label: { Image(systemName: "xmark").font(.caption2) }
                                .buttonStyle(.borderless)
                        }
                        .padding(.horizontal, 6).padding(.vertical, 2)
                        .background(Capsule().fill(Color.secondary.opacity(0.12)))
                    }
                }
            }
        }
    }
}

/// Shown until the key file is checked: move it to a USB drive, then verify it there.
struct KeyCheckCard: View {
    @Environment(AppModel.self) private var model
    let status: BackupStatus

    var keyPath: String? { model.backups.newKeyFile ?? status.keySavedPath }

    var body: some View {
        Card(tint: .lavender) {
            VStack(alignment: .leading, spacing: 10) {
                Label("Before the first backup: put the key file somewhere safe", systemImage: "key.fill")
                    .font(.headline)
                if let p = keyPath {
                    HStack {
                        Text("It was saved to").foregroundStyle(.secondary)
                        Text(p).textSelection(.enabled).lineLimit(2).truncationMode(.middle)
                        if FileManager.default.fileExists(atPath: p) {
                            Button("Show in Finder") {
                                NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: p)])
                            }
                        }
                    }
                }
                VStack(alignment: .leading, spacing: 4) {
                    Text("1. Move the file to a USB drive. A second copy (another drive, or a printout kept with your recovery kit) is a good idea.")
                    Text("2. Choose it on the USB drive to check that it opens this backup.")
                }
                .fixedSize(horizontal: false, vertical: true)
                Text("Don't keep it in Google Drive or iCloud: anyone with that file and access to the backups can open them.")
                    .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                HStack {
                    Spacer()
                    if model.backups.busy { ProgressView().controlSize(.small) }
                    Button("Verify Key File…") {
                        if let u = Pick.file(prompt: "Verify", message: "Choose the backup key file on its USB drive") {
                            Task { await model.backups.verifyKey(u) }
                        }
                    }
                    .buttonStyle(.borderedProminent)
                }
            }
            .padding(6)
        }
    }
}

// MARK: Restore

struct RestoreSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var useFile = true
    @State private var keyFile: URL?
    @State private var typed = ""
    @State private var passphrase = ""
    @State private var needsPassphrase = false
    @State private var where_ = "auto"
    @State private var disk: URL?
    @State private var versions: BackupVersionsReply?
    @State private var chosen: UInt64?
    @State private var dest = Pick.downloads.appendingPathComponent("LockTight Restore")
    @State private var overwrite = false
    @State private var confirmReplace = false
    @State private var loading = false
    @State private var error: String?

    var backups: BackupModel { model.backups }

    var key: BackupKeySource? {
        if useFile { return keyFile.map(BackupKeySource.file) }
        let t = typed.trimmingCharacters(in: .whitespacesAndNewlines)
        return t.isEmpty ? nil : .typed(t)
    }

    var target: String? {
        switch where_ {
        case "drive": return "drive"
        case "disk": return disk.map { "local:\($0.path)" }
        default: return nil
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Restore from a backup").font(.title2.weight(.semibold))
            if let r = backups.restoreResult {
                result(r)
            } else if backups.restoring {
                running
            } else {
                form
            }
        }
        .padding(20)
        .frame(width: 600)
    }

    var form: some View {
        VStack(alignment: .leading, spacing: 12) {
            Card("The key file", tint: .lavender) {
                VStack(alignment: .leading, spacing: 6) {
                    Picker("", selection: $useFile) {
                        Text("Choose the key file").tag(true)
                        Text("Type the 24 words or the characters").tag(false)
                    }
                    .pickerStyle(.radioGroup).labelsHidden()
                    if useFile {
                        HStack {
                            Text(keyFile?.path ?? "No file chosen").foregroundStyle(keyFile == nil ? .secondary : .primary)
                                .lineLimit(1).truncationMode(.middle)
                            Button("Choose…") {
                                keyFile = Pick.file(prompt: "Use", message: "Choose the backup key file")
                                versions = nil
                            }
                        }
                    } else {
                        TextEditor(text: $typed)
                            .font(.body.monospaced())
                            .frame(height: 64)
                            .overlay(RoundedRectangle(cornerRadius: 4).stroke(Color.secondary.opacity(0.3)))
                            .onChange(of: typed) { versions = nil }
                    }
                    if needsPassphrase {
                        SecureField("The key file's passphrase", text: $passphrase).frame(width: 280)
                    }
                }
                .padding(4).frame(maxWidth: .infinity, alignment: .leading)
            }
            Card("Where the backup is", tint: .lavender) {
                VStack(alignment: .leading, spacing: 6) {
                    Picker("", selection: $where_) {
                        if backups.hasBackup { Text("Where this Mac backs up to").tag("auto") }
                        Text("Google Drive").tag(backups.hasBackup ? "drive" : "auto")
                        Text("A folder on a disk").tag("disk")
                    }
                    .pickerStyle(.radioGroup).labelsHidden()
                    if where_ == "disk" {
                        HStack {
                            Text(disk?.path ?? "No folder chosen").lineLimit(1).truncationMode(.middle)
                            Button("Choose…") {
                                disk = Pick.folders(prompt: "Use", message: "Choose the folder holding the backup (the one containing LockTight)",
                                                    multiple: false, start: URL(fileURLWithPath: "/Volumes")).first
                                versions = nil
                            }
                        }
                    }
                }
                .padding(4).frame(maxWidth: .infinity, alignment: .leading)
            }
            if let v = versions {
                Card("Version (Backup ID \(v.backupId))", tint: .lavender) {
                    VStack(alignment: .leading, spacing: 4) {
                        if let w = v.warning(for: chosen) {
                            Label(w, systemImage: "exclamationmark.triangle.fill")
                                .foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
                        }
                        ForEach(v.versions) { info in
                            Button { chosen = info.version } label: {
                                HStack {
                                    Image(systemName: chosen == info.version ? "largecircle.fill.circle" : "circle")
                                        .foregroundStyle(info.problem == nil ? Color.accentColor : .secondary)
                                    VStack(alignment: .leading, spacing: 1) {
                                        Text("Version \(info.version)" + (info.createdAt.map { ", \(Fmt.date($0))" } ?? ""))
                                        if let p = info.problem {
                                            Text("Can't be used: \(p)").font(.caption).foregroundStyle(.orange)
                                        } else {
                                            Text("\(info.files) files, \(Fmt.bytes(info.bytes)) · \(info.roots.joined(separator: ", "))")
                                                .font(.caption).foregroundStyle(.secondary)
                                        }
                                    }
                                }
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                            .allowsHitTesting(info.problem == nil)
                            .accessibilityLabel("Version \(info.version)" + (info.problem.map { ", can't be used: \($0)" } ?? ", \(info.files) files"))
                            .accessibilityAddTraits(chosen == info.version ? .isSelected : [])
                        }
                    }
                    .padding(4).frame(maxWidth: .infinity, alignment: .leading)
                }
                Card("Restore into", tint: .lavender) {
                    VStack(alignment: .leading, spacing: 6) {
                        HStack {
                            Text(dest.path).lineLimit(1).truncationMode(.middle)
                            Button("Change…") {
                                if let u = Pick.folders(prompt: "Restore Here", message: "Where to put the restored files",
                                                        multiple: false, start: Pick.downloads).first {
                                    dest = u
                                }
                            }
                        }
                        if let real = RealLocation.behindLink(dest) {
                            Label("This folder is reached through a link. The files go to \(real)", systemImage: "arrow.turn.down.right")
                                .font(.callout).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
                                .textSelection(.enabled)
                        }
                        Toggle("Replace files that already exist there", isOn: $overwrite)
                        Text("Every restored file's SHA-512 is checked against the backup.")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                    .padding(4).frame(maxWidth: .infinity, alignment: .leading)
                }
            }
            if let e = error {
                Text(e).foregroundStyle(.orange).font(.callout).fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                Button("Cancel") { dismiss() }
                Spacer()
                if loading { ProgressView().controlSize(.small) }
                if versions == nil {
                    Button("Show Versions") { load() }
                        .buttonStyle(.borderedProminent)
                        .disabled(key == nil || loading || (where_ == "disk" && disk == nil))
                } else {
                    Button("Restore") {
                        if overwrite { confirmReplace = true } else { restore() }
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(chosen == nil)
                    .confirmationDialog("Replace files in \(dest.lastPathComponent)?", isPresented: $confirmReplace) {
                        Button("Replace with Version \(chosen ?? 0)", role: .destructive) { restore() }
                    } message: {
                        Text(chosen.flatMap { versions?.beforeReplacing(with: $0) } ?? "")
                    }
                }
            }
        }
    }

    var running: some View {
        VStack(alignment: .leading, spacing: 8) {
            if let f = backups.restoreProgress?.fraction {
                ProgressView(value: f)
            } else {
                ProgressView().progressViewStyle(.linear)
            }
            Text(backups.restoreProgress?.detail ?? "Starting…").font(.caption).foregroundStyle(.secondary)
            HStack {
                Spacer()
                Button("Stop") { backups.stopRestore() }
            }
        }
    }

    func result(_ r: BackupRestoreReply) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Label("Restored \(r.filesRestored) file(s), \(Fmt.bytes(r.bytesRestored)), from version \(r.version).",
                  systemImage: r.problems.isEmpty ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
            if !r.skippedExisting.isEmpty {
                Text("\(r.skippedExisting.count) file(s) already existed and were kept.").foregroundStyle(.secondary)
            }
            if let n = r.renamed, !n.isEmpty {
                Text("\(n.count) file(s) got a new name, because this disk treats their names as the same as another file's:")
                    .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                ScrollView {
                    VStack(alignment: .leading) {
                        ForEach(n) { Text("\($0.from) → \($0.to)").font(.caption) }
                    }
                }
                .frame(maxHeight: 80)
            }
            if let m = r.missing, !m.isEmpty {
                Text("Not in this version: \(m.joined(separator: ", "))")
                    .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            if !r.problems.isEmpty {
                Text("Could not restore:").font(.headline)
                ScrollView {
                    VStack(alignment: .leading) {
                        ForEach(r.problems, id: \.self) { Text($0).font(.caption) }
                    }
                }
                .frame(maxHeight: 120)
            }
            HStack {
                Button("Show in Finder") { NSWorkspace.shared.activateFileViewerSelecting([dest]) }
                Spacer()
                Button("Done") {
                    backups.restoreResult = nil
                    dismiss()
                }
                .buttonStyle(.borderedProminent)
            }
        }
    }

    func load() {
        guard let key else { return }
        loading = true
        error = nil
        Task {
            defer { loading = false }
            do {
                let v = try await backups.versions(key: key, target: target,
                                                   passphrase: passphrase.isEmpty ? nil : passphrase)
                versions = v
                chosen = v.preselected
            } catch LTError.keyPassphraseNeeded {
                needsPassphrase = true
                self.error = "This key file is protected with a passphrase: type it above."
            } catch {
                self.error = error.localizedDescription
            }
        }
    }

    func restore() {
        guard let key, let v = chosen else { return }
        Task {
            await backups.restore(key: key, target: target, version: v, to: dest, overwrite: overwrite,
                                  passphrase: passphrase.isEmpty ? nil : passphrase)
        }
    }
}

/// Pause, Resume and Stop for the running backup.
struct BackupControls: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        TransferControls(
            state: model.backups.transferState, noun: "backup",
            stopNote: "No new version is made, and your earlier backups stay. The next backup starts over. Pause keeps what was sent.",
            pause: { model.backups.pauseRun() },
            resume: { model.backups.resumeRun() },
            stop: { model.backups.stopRun() })
    }
}
