import LockTightKit
import SwiftUI

struct SettingsView: View {
    var body: some View {
        TabView {
            GeneralSettings().tabItem { Label("General", systemImage: "gearshape") }
            Form { AutoUploadSettings() }.formStyle(.grouped)
                .tabItem { Label("Uploads", systemImage: "arrow.up.circle") }
            SecuritySettings().tabItem { Label("Touch ID", systemImage: "touchid") }
            PerformanceSettings().tabItem { Label("Performance", systemImage: "speedometer") }
        }
        .frame(width: 520)
        .padding(20)
    }
}

struct GeneralSettings: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        @Bindable var settings = model.settings
        Form {
            SwiftUI.Section {
                Picker("Lock automatically after", selection: $settings.autoLockMinutes) {
                    ForEach(AutoLockPolicy.choices, id: \.self) { m in
                        Text(AutoLockPolicy.label(m)).tag(m)
                    }
                }
                note("Counted from unlocking. An upload, a check, a repair, a copy in the LockTight folder and a download of offline files finish first. Copies and downloads get at most 12 hours for that.")
                Toggle("Tell me 5 minutes before", isOn: $settings.autoLockNotice)
                    .disabled(settings.autoLockMinutes == nil)
                note("Save what you have open in the LockTight folder by then. The notification has a button to stay unlocked.")
                if model.notificationsOff {
                    HStack {
                        Label("Notifications are off for LockTight. Only the menu bar shows it.", systemImage: "bell.slash")
                            .font(.caption).foregroundStyle(Tint.peach.base)
                            .fixedSize(horizontal: false, vertical: true)
                        Spacer()
                        Button("Open System Settings…") { Notifier.openSettings() }.controlSize(.small)
                    }
                }
                Picker("When the Mac goes to sleep", selection: $settings.onSleep) {
                    ForEach(SleepLock.allCases) { Text($0.label).tag($0) }
                }
                note(settings.onSleep.explanation)
            }
            SwiftUI.Section {
                if model.vaults.count > 1 {
                    VaultPicker()
                }
                LabeledContent("In Finder at", value: model.settings.mountURL.path)
                note("To create or recover another vault, lock LockTight and choose Create or Recover Another Vault in its window.")
            }
            SwiftUI.Section {
                OpenAtLoginToggle()
            }
            SwiftUI.Section {
                ProblemReportRow()
                AboutRow()
            }
        }
        .formStyle(.grouped)
        .task { await model.checkNotifications() }
    }

    private func note(_ text: String) -> some View {
        Text(text).font(.caption).foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
    }
}

/// The version, and the licenses that come with the app.
struct AboutRow: View {
    var body: some View {
        LabeledContent("LockTight \(AppVersion.short), beta") {
            HStack(spacing: 8) {
                file("License", "LICENSE", nil)
                file("Third-Party Notices", "THIRD_PARTY_NOTICES", "txt")
            }
        }
        .help("Built from commit \(AppVersion.info("LTSourceCommit") ?? "unknown")")
    }

    @ViewBuilder
    func file(_ title: String, _ name: String, _ ext: String?) -> some View {
        // Both are copied in by scripts/build-app.sh; a plain `swift build` has neither.
        if let url = Bundle.main.url(forResource: name, withExtension: ext) {
            Button(title) {
                let textEdit = URL(fileURLWithPath: "/System/Applications/TextEdit.app")
                NSWorkspace.shared.open([url], withApplicationAt: textEdit, configuration: NSWorkspace.OpenConfiguration())
            }
        }
    }
}

/// Auto upload of Finder changes: on or off, at set times or after changes, on which networks, and
/// when to ask first. In Settings → Uploads and in Finder Changes.
struct AutoUploadSettings: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        @Bindable var settings = model.settings
        let s = settings.autoUpload
        SwiftUI.Section {
            Toggle("Upload Finder changes automatically", isOn: $settings.autoUploadEnabled)
            Text("In case you forget: changes made in ~/LockTight wait on this Mac, not encrypted, until they're uploaded.")
                .font(.caption).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
        if s.enabled {
            SwiftUI.Section {
                Picker("When", selection: $settings.autoUploadWhen) {
                    ForEach(AutoUploadWhen.allCases) { w in Text(w.label).tag(w) }
                }
                switch settings.autoUploadWhen {
                case .times:
                    times(s)
                case .changes:
                    Picker("Wait after the last change", selection: $settings.autoUploadWait) {
                        ForEach(ChangeWatch.choices, id: \.self) { m in Text(AutoLockPolicy.label(m)).tag(m) }
                    }
                    caption("Every change starts the wait again. So a file that you save several times goes up once, together with everything else that you changed. If the changes never stop, the upload starts after \(AutoLockPolicy.label(Int(ChangeWatch.longest(TimeInterval(settings.autoUploadWait * 60)) / 60))).")
                    caption("New and changed files send at least 256 MB with every upload, however small they are, because the vault keeps its files in blobs of that size. A longer wait puts more into one upload.")
                    caption("LockTight has to be unlocked to upload: if the vault locks or the Mac goes offline during the wait, it uploads at the next chance. The automatic lock lets the changes go up first.")
                }
                LoginHint(what: "Automatic uploads")
            }
            SwiftUI.Section {
                Toggle("Also on phone hotspots and in Low Data Mode", isOn: $settings.autoUploadOnMetered)
                Picker("Ask me first if it would delete or replace", selection: $settings.autoUploadAskAbove) {
                    ForEach(AutoUploadPolicy.askChoices, id: \.self) { n in
                        Text(AutoUploadPolicy.askLabel(n)).tag(n)
                    }
                }
                Text("Then the changes wait for you in Finder Changes, so a mistake (or a program gone wrong) can't replace many files in the vault while you're away. Deleted files can be restored until Clean Up either way.")
                    .font(.caption).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            SwiftUI.Section {
                LabeledContent {
                    AutoUploadPauseButton()
                } label: {
                    Text(model.autoUploadPauseText.map { "Paused \($0)" } ?? "Take a break")
                    Text("Nothing uploads by itself during a pause, scheduled backups included. Your schedule stays, and a missed upload runs when the pause ends.")
                        .font(.caption).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                LabeledContent("Next upload") { Text(model.nextAutoUploadText) }
                LabeledContent("Last finished automatic upload") {
                    Text(settings.lastAutoUpload.map { AutoUploadSchedule.whenText($0, now: model.now) } ?? "None yet")
                }
                if let t = settings.lastAutoTry, let why = settings.lastAutoProblem {
                    LabeledContent("Last try") {
                        Text("\(AutoUploadSchedule.whenText(t, now: model.now)), not finished: \(why)")
                            .multilineTextAlignment(.trailing)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                if let w = model.autoUploadWaiting {
                    Label("Waiting: \(w).", systemImage: "clock.badge.exclamationmark")
                        .foregroundStyle(Tint.peach.base)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
    }

    @ViewBuilder
    private func times(_ s: AutoUploadSchedule) -> some View {
        @Bindable var settings = model.settings
        Picker("Every", selection: $settings.autoUploadChoice) {
            ForEach(AutoUploadSchedule.choices) { c in Text(c.label).tag(c) }
        }
        DatePicker(s.unit == .days ? "At" : "Starting at", selection: Binding(
            get: {
                Calendar.current.date(bySettingHour: settings.autoUploadStart / 60,
                                      minute: settings.autoUploadStart % 60, second: 0, of: Date()) ?? Date()
            },
            set: { d in
                let c = Calendar.current.dateComponents([.hour, .minute], from: d)
                settings.autoUploadStart = (c.hour ?? 12) * 60 + (c.minute ?? 0)
            }
        ), displayedComponents: .hourAndMinute)
        if let times = s.dailyTimesText() { caption("Each day at \(times).") }
        caption("Pick a time when this Mac is usually on and on your Wi-Fi. LockTight has to be unlocked to upload: if it's locked then, or the Mac is asleep or offline, it uploads at the next chance.")
    }

    private func caption(_ s: String) -> some View {
        Text(s).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
    }
}

struct SecuritySettings: View {
    @Environment(AppModel.self) private var model
    @State private var asking = false
    @State private var passphrase = ""
    @State private var working = false
    @State private var error: String?

    var body: some View {
        Form {
            if let reason = model.touchIDUnavailable {
                Label(reason, systemImage: "touchid").foregroundStyle(.secondary)
            }
            Toggle("Unlock with Touch ID", isOn: Binding(
                get: { model.touchIDEnabled },
                set: { on in
                    if on {
                        asking = true
                    } else {
                        Task { await model.disableTouchID() }
                    }
                }
            ))
            .disabled(model.vault == nil || (model.touchIDUnavailable != nil && !model.touchIDEnabled))
            Text("A key that only this Mac's Secure Enclave can use, and only after your fingerprint, unlocks the vault. Adding or removing a fingerprint turns it off; your passphrase always works.")
                .font(.caption).foregroundStyle(.secondary)
            if asking {
                SecureField("Your passphrase", text: $passphrase)
                    .onSubmit(enable)
                HStack {
                    if let error { Text(error).foregroundStyle(.red).font(.caption) }
                    Spacer()
                    Button("Cancel") {
                        asking = false
                        passphrase = ""
                        error = nil
                    }
                    Button("Turn On", action: enable)
                        .buttonStyle(.borderedProminent)
                        .disabled(passphrase.isEmpty || working)
                }
            }
        }
        .formStyle(.grouped)
    }

    func enable() {
        let p = passphrase
        passphrase = ""
        working = true
        Task {
            do {
                try await model.enableTouchID(passphrase: p)
                asking = false
                error = nil
            } catch {
                self.error = error.localizedDescription
            }
            working = false
        }
    }
}

struct PerformanceSettings: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        @Bindable var settings = model.settings
        Form {
            Picker("Internet speed", selection: Binding(
                get: { settings.internetMode },
                set: { v in Task { await model.setMode(v) } }
            )) {
                ForEach(InternetMode.allCases) { m in Text(m.title).tag(m) }
            }
            Text(settings.internetMode.summary + ". Each mode is explained in the LockTight window under Internet Speed.")
                .font(.caption).foregroundStyle(.secondary)
            Picker("SSD cache", selection: $settings.ssdCache) {
                ForEach(CacheChoices.ssd, id: \.self) { Text(CacheChoices.label($0)).tag($0) }
            }
            .onChange(of: settings.ssdCache) { _, _ in Task { await model.applyCache() } }
            Picker("Memory cache", selection: $settings.ramCache) {
                ForEach(CacheChoices.ram, id: \.self) { Text(CacheChoices.label($0)).tag($0) }
            }
            .onChange(of: settings.ramCache) { _, _ in Task { await model.applyCache() } }
            Toggle("Show .zip files as folders", isOn: Binding(
                get: { settings.zipFolders },
                set: { v in Task { await model.setZipFolders(v) } }
            ))
            Text("The SSD cache holds encrypted pieces of recently used files, so they open faster. Files you keep offline are stored apart from it and do not count toward its size.")
                .font(.caption).foregroundStyle(.secondary)
            Toggle("Run Full Checks on phone hotspots and in Low Data Mode", isOn: $settings.checkOnMetered)
            Text("Off: a Full Check pauses on those networks and continues by itself on an ordinary one. Right now this Mac is on \(model.network.description).")
                .font(.caption).foregroundStyle(.secondary)
            HStack {
                Spacer()
                Button("Clear Cache") { Task { await model.clearCache() } }
                    .disabled(model.phase != .unlocked)
            }
        }
        .formStyle(.grouped)
    }
}
