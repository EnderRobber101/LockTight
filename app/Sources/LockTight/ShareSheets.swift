import AppKit
import LockTightKit
import SwiftUI

/// Share a folder, or change how it is shared.
struct ShareSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    /// Nil: a new one.
    let share: Share?
    @State private var folder: String?
    @State private var name = ""
    @State private var mode = ShareMode.readOnly
    @State private var username = ""
    @State private var password = ""
    /// The password that the share has now.
    @State private var old: String?
    /// What LockTight suggested. It follows the folder until the person types something else.
    @State private var suggested = ""
    @State private var failed: String?
    @State private var working = false

    init(share: Share?, folder: String? = nil) {
        self.share = share
        _folder = State(initialValue: share?.rootPath ?? folder)
        _name = State(initialValue: share?.slug ?? "")
        _mode = State(initialValue: share?.mode ?? .readOnly)
        _username = State(initialValue: share?.username ?? "")
        _password = State(initialValue: share == nil ? ShareNames.newPassword() : "")
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 10) {
                TintIcon(symbol: "folder.badge.person.crop", tint: .sky, size: 30)
                Text(share == nil ? "Share a folder" : "Change \"\(share!.slug)\"").font(.title3.weight(.semibold))
            }
            Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 12, verticalSpacing: 12) {
                InfoRow(label: "Folder") {
                    VStack(alignment: .leading, spacing: 4) {
                        HStack {
                            Text(folderText).lineLimit(1).truncationMode(.middle)
                                .foregroundStyle(folder == nil ? .secondary : .primary)
                            Spacer(minLength: 8)
                            Button("Choose…", action: choose)
                        }
                        if folder == "/" {
                            Label("Other devices see every file in the vault.", systemImage: "exclamationmark.triangle.fill")
                                .font(.caption).foregroundStyle(Tint.butter.base)
                        }
                    }
                }
                InfoRow(label: "Name") {
                    field($name, "photos", hint: "It is the last part of the address.", wrong: wrongName)
                }
                InfoRow(label: "Devices can") {
                    VStack(alignment: .leading, spacing: 4) {
                        Picker("Devices can", selection: $mode) {
                            ForEach(ShareMode.allCases) { Text($0.title).tag($0) }
                        }
                        .pickerStyle(.radioGroup).labelsHidden()
                        Text(mode.explanation).font(.caption).foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                InfoRow(label: "User name") {
                    field($username, "photos", hint: nil, wrong: ShareDraft.problem(username: username))
                }
                InfoRow(label: "Password") {
                    VStack(alignment: .leading, spacing: 4) {
                        PasswordField(text: $password)
                        HStack(spacing: 8) {
                            Button("New Password") { password = ShareNames.newPassword() }.controlSize(.small)
                            CopyButton(text: password, secret: true).disabled(password.isEmpty)
                        }
                        caption(share != nil && old != nil && password != old
                            ? "Devices that use the earlier password are cut off, and need the new one."
                            : "It is kept with the vault's key on this Mac, and you can look at it later.",
                            wrong: password.isEmpty && share != nil && old == nil ? nil : ShareDraft.problem(password: password))
                    }
                }
            }
            .fixedSize(horizontal: false, vertical: true)
            if let f = failed {
                Label(f, systemImage: "exclamationmark.triangle.fill").foregroundStyle(Tint.rose.base)
                    .fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                if working { ProgressView().controlSize(.small) }
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button(share == nil ? "Share Folder" : "Save Changes") { Task { await save() } }
                    .buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction)
                    .disabled(!ready)
            }
        }
        .padding(22)
        .frame(width: 540)
        .task {
            if let f = folder, name.isEmpty { suggest(f) }
            guard let share, old == nil else { return }
            do {
                let now = try await model.sharePassword(share.id)
                old = now
                if password.isEmpty { password = now }
            } catch {
                failed = error.localizedDescription
            }
        }
        .onDisappear { password = "" }
    }

    private var others: [Share] { model.sharing.state?.shares ?? [] }
    private var wrongName: String? { ShareDraft.problem(slug: name, others: others, id: share?.id) }
    private var folderText: String {
        guard let folder else { return "No folder chosen" }
        return folder == "/" ? "The whole vault" : folder
    }

    private var ready: Bool {
        !working && folder != nil && wrongName == nil && ShareDraft.problem(username: username) == nil
            && ShareDraft.problem(password: password) == nil
    }

    private func field(_ text: Binding<String>, _ example: String, hint: String?, wrong: String?) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            TextField("", text: text, prompt: Text(example)).textFieldStyle(.roundedBorder).labelsHidden()
            if hint != nil || wrong != nil && !text.wrappedValue.isEmpty {
                caption(hint ?? "", wrong: text.wrappedValue.isEmpty ? nil : wrong)
            }
        }
    }

    private func caption(_ text: String, wrong: String?) -> some View {
        Text(wrong ?? text).font(.caption).foregroundStyle(wrong == nil ? AnyShapeStyle(.secondary) : AnyShapeStyle(Tint.rose.base))
            .fixedSize(horizontal: false, vertical: true)
    }

    private func choose() {
        guard let mp = model.mountpoint else { return }
        let p = NSOpenPanel()
        p.canChooseFiles = false
        p.canChooseDirectories = true
        p.canCreateDirectories = true
        p.directoryURL = URL(fileURLWithPath: mp)
        p.prompt = "Choose"
        p.message = "Choose the folder in LockTight that other devices can open."
        guard p.runModal() == .OK, let url = p.url else { return }
        guard let path = model.vaultPath(for: url) else {
            failed = "Only folders inside the LockTight folder can be shared."
            return
        }
        failed = nil
        folder = path
        suggest(path)
    }

    private func suggest(_ path: String) {
        let new = ShareNames.suggest(folder: path, others: others.filter { $0.id != share?.id })
        if name.isEmpty || name == suggested { name = new }
        if username.isEmpty || username == suggested { username = new }
        suggested = new
    }

    private func save() async {
        guard let folder, ready else { return }
        working = true
        defer { working = false }
        failed = nil
        do {
            try await model.changeSharing(.share(ShareDraft(id: share?.id, slug: name, rootPath: folder, mode: mode, username: username,
                                                            password: password == old ? nil : password)))
            dismiss()
        } catch {
            failed = error.localizedDescription
        }
    }
}

/// A password that is hidden until somebody wants to see it.
struct PasswordField: View {
    @Binding var text: String
    @State private var shown = false

    var body: some View {
        HStack(spacing: 8) {
            Group {
                if shown {
                    TextField("", text: $text).font(.body.monospaced())
                } else {
                    SecureField("", text: $text)
                }
            }
            .textFieldStyle(.roundedBorder).labelsHidden()
            .accessibilityLabel("Password")
            Button(shown ? "Hide" : "Show") { shown.toggle() }.controlSize(.small)
        }
    }
}

/// Everything that another device needs to open a shared folder.
struct ConnectSheet: View {
    enum Device: String, CaseIterable, Identifiable {
        case phone = "iPhone, iPad"
        case mac = "Mac"
        case windows = "Windows"
        case linux = "Linux"
        case other = "Android"
        var id: String { rawValue }
    }

    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let share: Share
    @State private var device = Device.phone
    @State private var chosen: String?
    @State private var password: String?
    @State private var shown = false
    @State private var failed: String?

    init(share: Share, password: String? = nil, device: Device = .phone) {
        self.share = share
        _password = State(initialValue: password)
        _device = State(initialValue: device)
    }

    private var state: SharingState? { model.sharing.state }
    private var ways: [ShareWay] { state?.ways(to: share) ?? [] }
    private var way: ShareWay? { ways.first { $0.url == chosen } ?? ways.first { !$0.isName } ?? ways.first }
    /// The file managers of Linux take the address as a whole. Most other programs do not.
    private var asksForParts: Bool { device != .linux }
    /// The same address, as the programs of that system want to have it.
    private func address(_ w: ShareWay) -> String { device == .linux ? w.davs : w.url }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 10) {
                TintIcon(symbol: "laptopcomputer.and.iphone", tint: .lavender, size: 30)
                Text("Open \"\(share.slug)\" on another device").font(.title3.weight(.semibold))
            }
            if state?.on == false {
                HStack {
                    Label("Sharing is off, so no device can connect now.", systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(Tint.peach.base)
                    Spacer()
                    Button("Turn On Sharing") { Task { await turnOn() } }.buttonStyle(.borderedProminent)
                }
            }
            HStack(alignment: .top, spacing: 18) {
                details
                Spacer(minLength: 0)
                code
            }
            Divider()
            Picker("Device", selection: $device) {
                ForEach(Device.allCases) { Text($0.rawValue).tag($0) }
            }
            .pickerStyle(.segmented).labelsHidden()
            VStack(alignment: .leading, spacing: 6) {
                ForEach(Array(steps.enumerated()), id: \.offset) { n, s in
                    HStack(alignment: .firstTextBaseline, spacing: 8) {
                        Text("\(n + 1).").foregroundStyle(.secondary).monospacedDigit()
                        Text(s).fixedSize(horizontal: false, vertical: true)
                    }
                }
            }
            waiting
            if state?.on == true, state?.allowTls12 == false, let d = model.sharing.devices.items.first(where: { $0.standing == .oldTls }) {
                Label("\(d.ip) could not connect, because the program there does not have TLS 1.3. You can allow TLS 1.2 on the page Local Sharing, under Address and security.",
                      systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(Tint.peach.base).fixedSize(horizontal: false, vertical: true)
            }
            if let f = failed {
                Label(f, systemImage: "exclamationmark.triangle.fill").foregroundStyle(Tint.rose.base)
                    .fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                Spacer()
                Button("Done") { dismiss() }.keyboardShortcut(.defaultAction)
            }
        }
        .padding(22)
        .frame(width: 620)
        .task {
            guard password == nil else { return }
            do { password = try await model.sharePassword(share.id) } catch { failed = error.localizedDescription }
        }
        .onDisappear { password = nil }
    }

    private var details: some View {
        Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 12, verticalSpacing: 9) {
            if ways.count > 1 {
                InfoRow(label: "Network") {
                    Picker("Network", selection: Binding(get: { way?.url ?? "" }, set: { chosen = $0 })) {
                        ForEach(ways) { Text(title($0)).tag($0.url) }
                    }
                    .labelsHidden()
                }
            }
            InfoRow(label: "Address") {
                if let way {
                    VStack(alignment: .leading, spacing: 4) {
                        Text(address(way)).font(.callout.monospaced()).textSelection(.enabled)
                            .fixedSize(horizontal: false, vertical: true)
                        CopyButton(text: address(way), label: "Copy Address")
                    }
                } else {
                    Text("This Mac is not in a network now.").foregroundStyle(Tint.peach.base)
                }
            }
            if let way, asksForParts {
                InfoRow(label: "Or in parts") {
                    Text(verbatim: "Server \(way.host), port \(way.port), path \(way.path)").font(.callout.monospaced())
                        .textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                }
            }
            InfoRow(label: "User name") {
                HStack {
                    Text(share.username).font(.callout.monospaced()).textSelection(.enabled)
                    CopyButton(text: share.username, label: "Copy Name")
                }
            }
            InfoRow(label: "Password") {
                HStack {
                    Text(shown ? password ?? "" : "••••••••••••").font(.callout.monospaced())
                    Button(shown ? "Hide" : "Show") { shown.toggle() }.controlSize(.small)
                    CopyButton(text: password ?? "", secret: true, label: "Copy Password")
                }
                .disabled(password == nil)
            }
            if let f = state?.certificate?.fingerprint {
                InfoRow(label: "Fingerprint") {
                    Text(FingerprintText.lines(f)).font(.system(size: 9.5, design: .monospaced)).foregroundStyle(.secondary)
                        .textSelection(.enabled).fixedSize()
                }
            }
        }
        // The rows would share out the height of the code beside them.
        .fixedSize(horizontal: false, vertical: true)
    }

    @ViewBuilder
    private var code: some View {
        if let way, let img = RecoveryKit.qrImage(way.url, scale: 5) {
            VStack(spacing: 5) {
                Image(decorative: img, scale: 1).interpolation(.none).resizable()
                    .frame(width: 132, height: 132)
                    .padding(6).background(RoundedRectangle(cornerRadius: 8).fill(.white))
                    .accessibilityElement().accessibilityLabel("QR code of the address")
                Text("Only the address,\nnot the password").font(.caption).foregroundStyle(.secondary)
                    .multilineTextAlignment(.center).fixedSize()
            }
        }
    }

    /// Devices that were just turned away. The one in the person's hand is most likely one of them.
    @ViewBuilder
    private var waiting: some View {
        if state?.on == true, state?.aclMode == .allowlist {
            let all = model.sharing.waiting.prefix(3)
            VStack(alignment: .leading, spacing: 8) {
                Text(all.isEmpty ? "A new device is turned away the first time. It then shows up here, and you can allow it." : "These devices were turned away, because you have not allowed them yet:")
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                if model.sharing.firewallBlocks {
                    FirewallNotice()
                } else if all.isEmpty {
                    Text("If it does not show up, check that it is in the same network. The firewall of this Mac can also keep it out: look in System Settings, under Network > Firewall.")
                        .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
                ForEach(Array(all)) { d in
                    HStack {
                        Text(d.ip).font(.callout.monospaced()).lineLimit(1).truncationMode(.middle)
                        Text(Fmt.relative(Date(timeIntervalSince1970: TimeInterval(d.lastSeen)))).font(.caption).foregroundStyle(.secondary)
                        Spacer()
                        DeviceButtons(device: d)
                    }
                }
            }
            .padding(10)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(RoundedRectangle(cornerRadius: 8, style: .continuous).fill(Tint.butter.soft))
        }
    }

    private func turnOn() async {
        failed = nil
        do { try await model.changeSharing(.turn(true)) } catch { failed = error.localizedDescription }
    }

    private func title(_ w: ShareWay) -> String {
        let n = w.network.title(model.sharing.names)
        if w.isName { return "\(n), by the name of this Mac" }
        let host = URL(string: w.url)?.host ?? ""
        return "\(n), \(host)"
    }

    private var steps: [String] {
        switch device {
        case .phone where share.mode == .dropBox:
            return ["Open an app for WebDAV and add a server with this address. The code has the address, too.",
                    "The app warns that it does not know the certificate. Accept it.",
                    "Enter the user name and the password. You can upload files there. The folder always looks empty."]
        case .phone:
            return ["Scan the code with the camera, and open the address in Safari.",
                    "Safari warns, because this Mac made its certificate itself. Choose Show Details, and then \"visit this website\".",
                    "Enter the user name and the password. You can open and download the files there.",
                    "Other apps can use the folder too, such as Infuse for films" + (share.mode == .readWrite ? ", or an app for WebDAV that adds files" : "")
                        + ". Add a server with the same address there. The protocol is WebDAV with HTTPS."]
        case .mac where state?.allowTls12 == true && share.mode != .dropBox:
            return ["In Finder choose Go > Connect to Server, and enter the address.",
                    "macOS warns that it does not know the certificate. Choose Show Certificate, compare the fingerprint, and continue.",
                    "Enter the user name and the password. The folder opens like a disk."]
        case .mac:
            // docs/LOCAL_SHARING.md, section 10: macOS's own WebDAV client has no TLS 1.3.
            let finder = share.mode == .dropBox ? "Finder cannot put files into a folder that it cannot read."
                : "Finder can open the folder only if you allow older encryption (TLS 1.2) on the page Local Sharing, under Address and security."
            return ["Use a program for WebDAV, such as Cyberduck, and add a server with this address. \(finder)",
                    "The program warns that it does not know the certificate. Compare the fingerprint if you see one, and accept it.",
                    "Enter the user name and the password." + (share.mode == .dropBox ? " You can upload files there. The folder always looks empty."
                        : " If you only want to view and download files, you can open the address in Safari instead.")]
        case .windows:
            return ["Use a program for WebDAV, such as WinSCP or Cyberduck. The Explorer of Windows does not accept a certificate that a Mac made itself.",
                    "Add a server with this address. The protocol is WebDAV with TLS (HTTPS).",
                    "The program warns that it does not know the certificate. Compare the fingerprint if you see one, and accept it.",
                    "Enter the user name and the password." + (share.mode == .dropBox ? " You can upload files there. The folder always looks empty." : "")]
        case .linux:
            return ["In Files (GNOME) open Network, or Other Locations in older versions, and enter this address. Dolphin (KDE) needs webdavs:// in the place of davs://.",
                    "The program warns that it does not know the certificate. Compare the fingerprint if you see one, and continue.",
                    "Enter the user name and the password." + (share.mode == .dropBox ? " You can put files there. The folder always looks empty." : " The folder opens like a disk.")]
        case .other:
            return ["Add a server with this address in a file manager that knows WebDAV. The protocol is WebDAV with TLS (HTTPS).",
                    "Compare the fingerprint if you see one, accept the certificate, and enter the user name and the password.",
                    share.mode == .dropBox ? "You can upload files there. The folder always looks empty."
                        : "A browser works as well, for opening and downloading files."]
        }
    }
}
