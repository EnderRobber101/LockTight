import AppKit
import LockTightKit
import SwiftUI

/// The menu bar window.
struct MenuContent: View {
    @Environment(AppModel.self) private var model
    @Environment(\.openWindow) private var openWindow
    @Environment(\.openSettings) private var openSettings

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            header
            if let b = model.banner {
                BannerView(banner: b) { model.banner = nil }
            }
            if model.phase != .setup { SignInCard(compact: true) }
            // The menu's own upload button follows below.
            if model.phase == .unlocked { DiskCard(compact: true) }
            switch model.phase {
            case .starting:
                ProgressView().frame(maxWidth: .infinity)
            case .noCLI:
                Text("The locktight tool is missing from the app. Rebuild it with scripts/build-app.sh.")
                    .foregroundStyle(.secondary)
            case .setup:
                Text("Set up LockTight to store files on Google Drive, encrypted on this Mac first.")
                    .fixedSize(horizontal: false, vertical: true)
                Button { openMain(.overview) } label: {
                    Label("Set Up LockTight…", systemImage: "sparkles").frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
            case .locked where model.removing != nil:
                HStack { ProgressView().controlSize(.small); Text(model.removing!) }
            case .locked, .unlocking:
                UnlockForm(compact: true)
                if model.fileListLost != nil {
                    Button { openMain(.overview) } label: {
                        Label("The newest file list is missing. Restore It…", systemImage: "doc.badge.arrow.up")
                    }
                    .buttonStyle(.borderless)
                }
                if model.storageGone != nil || model.vaultGone != nil {
                    Button { openMain(.overview) } label: {
                        Label("\(FilesGoneCard.title(model)). See What to Do…", systemImage: FilesGoneCard.symbol)
                    }
                    .buttonStyle(.borderless)
                }
            case .unlocked:
                unlocked
            case .locking:
                if let p = model.lockProblem {
                    Label(p, systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(Tint.peach.base).fixedSize(horizontal: false, vertical: true)
                    Button("Try Again") { Task { await model.retryLock() } }
                } else {
                    HStack { ProgressView().controlSize(.small); Text("Locking…") }
                }
            }
            if model.phase == .locked || model.phase == .unlocking || model.phase == .locking {
                actions
            }
            Divider()
            HStack {
                Button("Settings…") {
                    NSApp.activate(ignoringOtherApps: true)
                    openSettings()
                }
                Spacer()
                Button("Quit LockTight") { NSApp.terminate(nil) }
            }
            .buttonStyle(.borderless)
            .foregroundStyle(.secondary)
        }
        .padding(14)
        .frame(width: 330)
        // The window takes exactly the content's height. Without this, the menu bar window keeps
        // the tallest size it has had (a job's progress, a banner, the unlock form) and centers
        // smaller content in it, leaving empty space above and below.
        .fixedSize(horizontal: false, vertical: true)
        .fitWindowHeight()
    }

    /// The two big buttons every state shares: the app's window, and backing up.
    var actions: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                Button { openMain(nil) } label: {
                    Label("Open LockTight", systemImage: "macwindow").frame(maxWidth: .infinity)
                }
                backupButton
            }
            .controlSize(.large)
            if let line = model.backups.menuLine {
                Button { openBackups() } label: {
                    Label(line, systemImage: "externaldrive.badge.timemachine").font(.caption)
                }
                .buttonStyle(.borderless)
                .foregroundStyle(.secondary)
            }
            if model.backups.running {
                BackupControls()
            }
        }
    }

    @ViewBuilder
    var backupButton: some View {
        let b = model.backups
        if !b.hasBackup {
            Button { openBackups() } label: {
                Label("Set Up Backup", systemImage: "externaldrive.badge.plus").frame(maxWidth: .infinity)
            }
        } else if b.running {
            Button {} label: {
                Label("Backing Up…", systemImage: "arrow.triangle.2.circlepath").frame(maxWidth: .infinity)
            }
            .disabled(true)
        } else if b.unreadable != nil {
            Button { openBackups() } label: {
                Label("Fix Backup…", systemImage: "exclamationmark.triangle").frame(maxWidth: .infinity)
            }
        } else if b.status?.needsKeyCheck == true {
            Button { openBackups() } label: {
                Label("Check Key…", systemImage: "key").frame(maxWidth: .infinity)
            }
        } else {
            Button { Task { await b.backUpNow() } } label: {
                Label("Back Up Now", systemImage: "externaldrive.badge.timemachine").frame(maxWidth: .infinity)
            }
        }
    }

    var header: some View {
        HStack(spacing: 8) {
            Image(systemName: model.menuSymbol).font(.title2)
                .foregroundStyle(model.phase == .unlocked ? Tint.mint.base : .secondary)
            VStack(alignment: .leading, spacing: 1) {
                Text("LockTight").font(.headline)
                Text(stateLine).font(.caption).foregroundStyle(.secondary).lineLimit(1)
            }
        }
    }

    var stateLine: String {
        switch model.phase {
        case .unlocked:
            var s = "Unlocked"
            if let n = model.vault?.name { s += " · \(n)" }
            if let v = model.status?.vaultVersion { s += " · version \(v)" }
            return s
        case .unlocking: return model.awaitingTouchID ? "Waiting for Touch ID…" : "Unlocking…"
        case .locking: return model.lockProblem == nil ? "Locking…" : "May not be locked yet"
        case .setup: return "Not set up"
        case .noCLI: return "Damaged install"
        default: return "Locked"
        }
    }

    @ViewBuilder
    var unlocked: some View {
        Button {
            model.openInFinder()
        } label: {
            Label("Open in Finder", systemImage: "folder").frame(maxWidth: .infinity)
        }
        .buttonStyle(.borderedProminent)
        .controlSize(.large)

        if let st = model.status, st.needsKit, !st.readOnly {
            Button { openMain(.overview) } label: {
                Label("Enter Your Recovery Words…", systemImage: "key.fill").frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .tint(Tint.peach.base)
            .controlSize(.large)
            .help("LockTight needs to see them once. The vault takes no files from this Mac before that.")
        } else if let st = model.status, st.hasPending {
            Button { openMain(.overview) } label: {
                Label("Review Unfinished Upload…", systemImage: "exclamationmark.arrow.circlepath")
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .tint(Tint.peach.base)
            .controlSize(.large)
            .help("LockTight stopped partway through an upload. Nothing more is uploaded until you review it.")
        } else if let st = model.status, st.stagedItems > 0, model.job?.kind != "commit" {
            Button { openMain(.changes) } label: {
                Label("Upload \(st.stagedItems) Change\(st.stagedItems == 1 ? "" : "s")…", systemImage: "arrow.up.circle.fill")
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .tint(Tint.peach.base)
            .controlSize(.large)
            .help("Finder changes are kept on this Mac until you upload them. This shows exactly what will change in the vault first.")
        }
        // While something waits to upload by itself, and always while that is paused.
        if model.autoUploadsPaused || (model.settings.autoUploadEnabled && (model.status?.stagedItems ?? 0) > 0) {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Text(model.autoUploadPauseText.map { "Automatic uploads are paused \($0)." } ?? model.autoUploadLine)
                    .font(.caption)
                    .foregroundStyle(model.autoUploadWaiting == nil && !model.autoUploadsPaused ? .secondary : Tint.peach.base)
                    .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 0)
                AutoUploadPauseButton(compact: true).controlSize(.small)
            }
        }
        actions
        SharingMenuRow { openMain(.sharing) }

        if let j = model.job {
            JobProgressView(job: j, compact: true)
        }
        if let w = model.storage?.warning {
            Button {
                openMain(.overview)
            } label: {
                Label(w.isCritical ? "\(model.storage?.space?.service ?? "Storage") is almost full" : "\(model.storage?.space?.service ?? "Storage") is getting full",
                      systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(w.isCritical ? Tint.rose.base : Tint.peach.base)
            }
            .buttonStyle(.borderless)
            .help(w.message)
        }
        Picker("Internet", selection: Binding(
            get: { model.settings.internetMode },
            set: { v in Task { await model.setMode(v) } }
        )) {
            ForEach(InternetMode.allCases) { m in Text(m.shortTitle).tag(m) }
        }
        .pickerStyle(.segmented)
        .help(model.settings.internetMode.summary + ". Each mode is explained in the LockTight window under Internet Speed.")

        HStack {
            LockLine().font(.caption)
            Spacer()
            LockButton { Label($0, systemImage: "lock") }
                .keyboardShortcut("l")
        }
    }

    func openBackups() {
        NSApp.activate(ignoringOtherApps: true)
        openWindow(id: "backups")
    }

    func openMain(_ section: Section?) {
        if let section { model.section = section }
        NSApp.activate(ignoringOtherApps: true)
        openWindow(id: "main")
    }
}

/// Locks the vault, or as soon as a job or a copy is done. When only a copy holds that up, it
/// locks at once the second time.
struct LockButton<L: View>: View {
    @Environment(AppModel.self) private var model
    @ViewBuilder var label: (String) -> L

    private var now: Bool { model.lockWhenIdle && !model.jobRunning }

    var body: some View {
        Button {
            Task { now ? await model.lockNow() : await model.lock() }
        } label: {
            label(now ? "Lock Now" : "Lock")
        }
    }
}

/// When the vault locks by itself, and the button that puts it off. In the menu and on Overview.
struct LockLine: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        if model.lockWhenIdle {
            line(Text(model.jobRunning ? "Locks when the job finishes" : "Locks when the copying is done")) {
                Button("Cancel") { model.cancelLockWhenIdle() }
            }
        } else {
            switch model.lockStep {
            case .open, .lock:
                if let d = model.autoLockDeadline { line(remaining(d)) {} }
            case .soon:
                if let d = model.autoLockDeadline { line(remaining(d), urgent: true) { stay } }
            case .wait(let what):
                line(Text(LockLine.waits(what))) { stay }
            }
        }
    }

    static func waits(_ what: AutoLockPolicy.Reason) -> String {
        switch what {
        case .job: return "Locks when the job finishes"
        case .copy: return "Locks when the copying is done"
        case .download: return "Locks when your offline files are here"
        }
    }

    private var stay: some View {
        Button("Stay Unlocked") { model.stayUnlocked() }
            .help("LockTight stays unlocked \(model.autoLock.another).")
    }

    private func remaining(_ d: Date) -> Text { Text("Locks in \(d, style: .relative)") }

    private func line(_ text: Text, urgent: Bool = false, @ViewBuilder button: () -> some View) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            text.foregroundStyle(urgent ? AnyShapeStyle(Tint.peach.base) : AnyShapeStyle(.secondary))
                .fixedSize(horizontal: false, vertical: true)
            button().controlSize(.small)
        }
    }
}

/// Which vault to unlock, when this Mac has more than one.
struct VaultPicker: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Picker("Vault", selection: Binding(
            get: { model.vault?.id ?? "" },
            set: { model.settings.selectedVault = $0 }
        )) {
            ForEach(model.vaults) { v in
                Text("\(v.titleWithId) · \(v.backendLabel) · \(created(v))").tag(v.id)
            }
        }
        .disabled(model.phase != .locked)
    }

    private func created(_ v: VaultEntry) -> String {
        Date(timeIntervalSince1970: TimeInterval(v.createdAt)).formatted(date: .numeric, time: .omitted)
    }
}

/// Passphrase or Touch ID.
struct UnlockForm: View {
    @Environment(AppModel.self) private var model
    @Environment(\.openWindow) private var openWindow
    var compact = false
    @State private var passphrase = ""
    @FocusState private var focused: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            if model.vaults.count > 1 {
                VaultPicker()
            } else if let v = model.vault, !compact {
                Text("\(v.title) · \(v.backendLabel)").foregroundStyle(.secondary)
            }
            if model.vault?.kit == .unfinished {
                Text("This vault is not set up yet: its recovery words were never confirmed, so it takes no files. Enter its passphrase to get new recovery words. Words you noted earlier stop working when you confirm the new ones.")
                    .fixedSize(horizontal: false, vertical: true)
            }
            SecureField("Passphrase", text: $passphrase)
                .textFieldStyle(.roundedBorder)
                .focused($focused)
                .onSubmit(unlock)
                .disabled(model.phase == .unlocking)
            HStack {
                Button(action: unlock) {
                    Group {
                        if model.phase == .unlocking && !model.awaitingTouchID {
                            ProgressView().controlSize(.small)
                        } else {
                            Text(model.vault?.kit == .unfinished ? "Finish Setting Up" : "Unlock")
                        }
                    }
                    .frame(maxWidth: compact ? .infinity : nil)
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
                .disabled(passphrase.isEmpty || model.phase == .unlocking)

                if model.touchIDEnabled, model.vault?.kit != .unfinished {
                    Button {
                        Task { await model.unlockWithTouchID() }
                    } label: {
                        Label("Touch ID", systemImage: "touchid")
                            .frame(maxWidth: compact ? .infinity : nil)
                    }
                    .disabled(model.phase == .unlocking || model.touchIDUnavailable != nil)
                    .help(model.touchIDUnavailable ?? "Unlock with your fingerprint")
                }
            }
            .controlSize(compact ? .large : .regular)
            if model.phase == .unlocking && !model.awaitingTouchID {
                Text("Unlocking takes a few seconds: the key is derived with Argon2id.")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
        .onAppear { focused = true }
    }

    func unlock() {
        let p = passphrase
        passphrase = ""
        if model.vault?.kit == .unfinished {
            Task {
                await model.resumeSetup(passphrase: p)
                // The words are shown in the main window.
                if compact, model.resumedSetup != nil {
                    NSApp.activate(ignoringOtherApps: true)
                    openWindow(id: "main")
                }
            }
            return
        }
        Task { await model.unlock(passphrase: p) }
    }
}
