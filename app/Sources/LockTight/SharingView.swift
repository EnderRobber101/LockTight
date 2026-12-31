import AppKit
import LockTightKit
import SwiftUI

/// Folders of the open vault for other devices in the local network.
struct SharingView: View {
    @Environment(AppModel.self) private var model
    @State private var adding = false
    @State private var editing: Share?
    @State private var connecting: Share?

    var body: some View {
        Page(.sharing, subtitle: "Open folders of this vault on your phone, your tablet or another computer. They have to be in the same network as this Mac, or in the same VPN. It works only while the vault is unlocked.") {
            if let s = model.sharing.state {
                if let why = s.unreadable {
                    UnreadableSharingCard(why: why)
                } else {
                    SharingNotices(state: s)
                    SharingSwitchCard(state: s)
                    folders(s)
                    if !s.shares.isEmpty {
                        SharingDevicesCard(state: s)
                        SharingAccessCard(state: s)
                        SharingAddressCard(state: s)
                        SharingEndCard(state: s)
                    }
                }
            } else if let p = model.sharing.problem {
                Label(p, systemImage: "exclamationmark.triangle.fill").foregroundStyle(Tint.peach.base)
            } else {
                ProgressView().controlSize(.small)
            }
        }
        .task {
            while !Task.isCancelled {
                await model.refreshSharing()
                try? await Task.sleep(nanoseconds: 2_000_000_000)
            }
        }
        .sheet(isPresented: $adding) { ShareSheet(share: nil) }
        .sheet(item: $editing) { ShareSheet(share: $0) }
        .sheet(item: $connecting) { ConnectSheet(share: $0) }
    }

    private func folders(_ s: SharingState) -> some View {
        Card("Shared folders", symbol: "folder.fill", tint: .sky) {
            if s.shares.isEmpty {
                VStack(alignment: .leading, spacing: 10) {
                    Text("No folder is shared yet. You choose which folders other devices can open. Each one gets its own user name and password, and nobody sees the rest of the vault.")
                        .fixedSize(horizontal: false, vertical: true)
                    Button { adding = true } label: { Label("Share a Folder…", systemImage: "folder.badge.plus") }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.large)
                }
            } else {
                VStack(alignment: .leading, spacing: 10) {
                    ForEach(s.shares) { share in
                        if share.id != s.shares.first?.id { Divider() }
                        ShareRow(share: share, edit: { editing = share }, connect: { connecting = share })
                    }
                }
            }
        } accessory: {
            if !s.shares.isEmpty { Button("Add Folder…") { adding = true } }
        }
    }
}

/// The settings of sharing cannot be read. Nothing else on this page would work.
private struct UnreadableSharingCard: View {
    @Environment(AppModel.self) private var model
    let why: String
    @State private var asking = false

    var body: some View {
        Card("Sharing cannot be used now", symbol: "exclamationmark.triangle.fill", tint: .peach) {
            VStack(alignment: .leading, spacing: 8) {
                Text(why).fixedSize(horizontal: false, vertical: true)
                Text("Your files are not affected.").foregroundStyle(.secondary)
                HStack {
                    Spacer()
                    Button("Start Over…") { asking = true }.buttonStyle(.borderedProminent)
                }
            }
        }
        .confirmationDialog("Start over with sharing?", isPresented: $asking) {
            Button("Start Over") { Task { await model.askSharing(.startOver) } }
        } message: {
            Text("The shared folders, their passwords and the allowed devices have to be set up again. The files in the vault stay as they are. LockTight keeps the old settings in a file next to the new ones.")
        }
    }
}

/// macOS's firewall turns every device away. Only the person can change that.
struct FirewallNotice: View {
    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: "hand.raised.fill").foregroundStyle(Tint.rose.base)
            Text("The firewall of this Mac turns every other device away. Under Firewall > Options, turn off \"Block all incoming connections\", and set locktight to \"Allow incoming connections\".")
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 8)
            Button("Open Firewall…") { NSWorkspace.shared.open(Firewall.settings) }
        }
    }
}

/// What the person should know before anything else on this page.
private struct SharingNotices: View {
    @Environment(AppModel.self) private var model
    let state: SharingState
    @State private var renewing = false

    var body: some View {
        if let n = state.notice {
            notice(n, "info.circle.fill", .peach)
        }
        if let u = state.unsaved {
            notice("The last change could not be saved on this Mac, so it ends when the vault is locked. LockTight keeps trying. (\(u))",
                   "externaldrive.badge.exclamationmark", .rose)
        }
        if state.on, !state.networks.contains(where: { $0.used && $0.works }) {
            notice(state.networks.contains(where: \.used)
                    ? "No device can connect now. The reason is under Address and Security."
                    : "This Mac is not in a network now, so no device can reach it. Sharing works again as soon as there is a connection.",
                   "wifi.exclamationmark", .peach)
        }
        if model.sharing.firewallBlocks {
            FirewallNotice().padding(12)
                .background(RoundedRectangle(cornerRadius: 10, style: .continuous).fill(Tint.rose.soft))
        }
        if limited, state.shares.contains(where: { $0.mode != .readOnly }) {
            notice(model.status?.readOnly == true
                    ? "Another Mac writes to this vault. Until this Mac is its writer, other devices can only read, and Drop-Box folders are off."
                    : "The vault takes no files before you have shown LockTight your recovery words. Until then other devices can only read, and Drop-Box folders are off.",
                   "lock.doc", .slate)
        }
        if let c = state.certificate, c.needsUpdate {
            HStack(alignment: .top, spacing: 10) {
                Image(systemName: "checkmark.shield").foregroundStyle(Tint.peach.base)
                Text(c.endsSoon
                    ? "The certificate of this Mac ends on \(Fmt.date(c.expiresAt)). Update it, and accept it once more on each device."
                    : "This Mac has a new address (\(c.missing.joined(separator: ", "))) that is not in its certificate. Some devices do not connect by it before you update the certificate and accept it once more.")
                    .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 8)
                Button("Update Certificate…") { renewing = true }
            }
            .padding(12)
            .background(RoundedRectangle(cornerRadius: 10, style: .continuous).fill(Tint.peach.soft))
            .modifier(NewCertificateDialog(shown: $renewing))
        }
    }

    private var limited: Bool { model.status.map { $0.readOnly || $0.needsKit } ?? false }

    private func notice(_ text: String, _ symbol: String, _ tint: Tint) -> some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: symbol).foregroundStyle(tint.base)
            Text(text).fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
        }
        .padding(12)
        .background(RoundedRectangle(cornerRadius: 10, style: .continuous).fill(tint.soft))
    }
}

private struct NewCertificateDialog: ViewModifier {
    @Environment(AppModel.self) private var model
    @Binding var shown: Bool

    func body(content: Content) -> some View {
        content.confirmationDialog("Make a new certificate?", isPresented: $shown) {
            Button("Make New Certificate") { Task { await model.askSharing(.newCertificate) } }
        } message: {
            Text("Devices that are connected now are cut off. Each device warns about the new certificate once, and you accept it there as you did the first time. The passwords stay the same.")
        }
    }
}

private struct SharingSwitchCard: View {
    @Environment(AppModel.self) private var model
    let state: SharingState

    var body: some View {
        Card(state.on ? "Sharing is on" : "Sharing is off", symbol: Section.sharing.symbol, tint: state.on ? .mint : .slate) {
            Text(line).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        } accessory: {
            if model.sharing.busy { ProgressView().controlSize(.small) }
            Toggle("Local sharing", isOn: Binding(
                get: { state.on },
                set: { on in Task { await model.askSharing(.turn(on)) } }
            ))
            .toggleStyle(.switch)
            .labelsHidden()
            .disabled(state.shares.isEmpty)
        }
    }

    private var line: String {
        if state.shares.isEmpty { return "Choose a folder to share first." }
        if !state.on { return "No device can connect now." }
        let sum = SharingSummary(on: true, shares: state.shares.filter(\.enabled).count, clients: model.sharing.devices.activeClients)
        return sum.text + ". Turning it off ends every connection at once."
    }
}

private struct ShareRow: View {
    @Environment(AppModel.self) private var model
    let share: Share
    let edit: () -> Void
    let connect: () -> Void
    @State private var removing = false

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            TintIcon(symbol: share.mode.symbol, tint: share.enabled ? .sky : .slate, size: 26)
            VStack(alignment: .leading, spacing: 5) {
                HStack(spacing: 8) {
                    Text(share.slug).font(.body.weight(.semibold))
                    Pill(text: share.mode.title, tint: share.mode == .readOnly ? .slate : .lavender)
                }
                Text(share.isWholeVault ? "The whole vault" : share.rootPath)
                    .font(.callout).foregroundStyle(.secondary)
                    .lineLimit(1).truncationMode(.middle)
                    .help(share.rootPath)
                if let why = share.disabledReason {
                    Label(why, systemImage: "exclamationmark.triangle.fill")
                        .font(.callout).foregroundStyle(Tint.butter.base)
                        .fixedSize(horizontal: false, vertical: true)
                }
                HStack(spacing: 8) {
                    Button("Connect a Device…", action: connect).disabled(!share.enabled)
                    Button("Edit…", action: edit)
                    Button("Remove…") { removing = true }
                }
                .controlSize(.small)
            }
            Spacer(minLength: 8)
            Toggle("Share \(share.slug)", isOn: Binding(
                get: { share.enabled },
                set: { on in Task { await model.askSharing(.shareOn(share.id, on)) } }
            ))
            .toggleStyle(.switch)
            .controlSize(.small)
            .labelsHidden()
            .help(share.enabled ? "Turn off only this folder. Its connections end at once." : "Share this folder again.")
        }
        .confirmationDialog("Stop sharing \"\(share.slug)\"?", isPresented: $removing) {
            Button("Stop Sharing") { Task { await model.askSharing(.removeShare(share.id)) } }
        } message: {
            Text("Devices cannot open it any more, and its password is deleted. The folder and its files stay in the vault.")
        }
    }
}

/// Every device that connected or tried to.
private struct SharingDevicesCard: View {
    @Environment(AppModel.self) private var model
    let state: SharingState

    private var query: DeviceQuery { model.sharing.query }
    private var devices: ShareDevices { model.sharing.devices }

    var body: some View {
        Card("Devices", symbol: "laptopcomputer.and.iphone", tint: .lavender) {
            VStack(alignment: .leading, spacing: 8) {
                if devices.totalTracked == 0 {
                    Text(state.aclMode == .allowlist
                        ? "Devices show up here when they connect. A new device is turned away the first time. Then you choose Allow next to it here, and try again on the device."
                        : "Devices show up here when they connect.")
                        .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                } else {
                    HStack(spacing: 10) {
                        Picker("Show", selection: Binding(get: { query.filter }, set: { f in ask { $0.filter = f } })) {
                            ForEach(DeviceQuery.Filter.allCases) { Text($0.title).tag($0) }
                        }
                        .pickerStyle(.segmented).fixedSize()
                        Spacer(minLength: 0)
                        Picker("Sort by", selection: Binding(get: { query.sort }, set: { s in ask { $0.sort = s } })) {
                            ForEach(DeviceQuery.Sort.allCases) { Text($0.title).tag($0) }
                        }
                        .fixedSize()
                    }
                    if devices.items.isEmpty {
                        Text(query.filter == .active ? "No device is connected now." : "No device was turned away.")
                            .foregroundStyle(.secondary).padding(.vertical, 4)
                    }
                    ForEach(devices.items) { d in
                        Divider()
                        DeviceRow(device: d, isOpen: query.expandIp == d.ip) {
                            let open = query.expandIp == d.ip
                            ask(page: query.page) { $0.expandIp = open ? nil : d.ip }
                        }
                    }
                    if devices.totalPages > 1 { pages }
                }
            }
        } accessory: {
            if devices.totalTracked > 0 {
                Button("Clear List") { Task { await model.clearDevices() } }
                    .help("Forgets what happened before. Devices that are connected stay connected and stay in the list.")
            }
        }
    }

    private var pages: some View {
        HStack {
            let first = devices.page * devices.pageSize + 1
            Text("\(first) to \(first + max(0, devices.items.count - 1)) of \(devices.totalMatching)")
                .font(.caption).foregroundStyle(.secondary)
            Spacer()
            Button("Previous") { ask(page: devices.page - 1) { _ in } }.disabled(devices.page == 0)
            Button("Next") { ask(page: devices.page + 1) { _ in } }.disabled(devices.page + 1 >= devices.totalPages)
        }
        .controlSize(.small)
    }

    /// Another order or another choice begins with its first page.
    private func ask(page: Int = 0, _ change: (inout DeviceQuery) -> Void) {
        var q = query
        q.page = page
        change(&q)
        Task { await model.showDevices(q) }
    }
}

struct DeviceRow: View {
    @Environment(AppModel.self) private var model
    let device: ShareDevice
    let isOpen: Bool
    let toggle: () -> Void
    @State private var asking = false

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 10) {
                Button(action: toggle) {
                    Image(systemName: isOpen ? "chevron.down" : "chevron.right")
                        .font(.caption.weight(.semibold)).frame(width: 14, height: 20).contentShape(Rectangle())
                }
                .buttonStyle(.plain).foregroundStyle(.secondary)
                .accessibilityLabel("History of \(device.ip)")
                VStack(alignment: .leading, spacing: 2) {
                    Text(device.ip).font(.callout.monospaced()).lineLimit(1).truncationMode(.middle).textSelection(.enabled)
                    Text(about).font(.caption).foregroundStyle(.secondary)
                        .help("Last seen \(Self.exact(device.lastSeen))")
                    if device.standing == .oldTls {
                        Text(model.sharing.state?.allowTls12 == true
                            ? "TLS 1.2 is allowed now, so try again there. A program with an even older encryption cannot connect."
                            : "The program there does not have TLS 1.3. You can allow TLS 1.2 under Address and security.")
                            .font(.caption).foregroundStyle(Tint.peach.base).fixedSize(horizontal: false, vertical: true)
                    }
                }
                Spacer(minLength: 8)
                Pill(text: badge.0, tint: badge.1)
                DeviceButtons(device: device)
            }
            if isOpen { history }
        }
    }

    private var about: String {
        let n = device.attemptCount
        let count = n == 1 ? "1 attempt" : "\(n) attempts"
        let seen = Fmt.relative(Date(timeIntervalSince1970: TimeInterval(device.lastSeen)), now: max(model.now, Date()))
        return "\(device.network.title) · \(count) · \(seen)"
    }

    private var badge: (String, Tint) {
        switch device.standing {
        case .connected: return ("Connected", .mint)
        case .allowed: return ("Allowed", .sky)
        case .waiting: return ("Not allowed yet", .butter)
        case .blocked: return ("Blocked", .rose)
        case .wrongLogin: return ("Wrong password", .peach)
        case .oldTls: return ("Older encryption", .peach)
        case .trouble: return ("No connection", .peach)
        }
    }

    private var history: some View {
        VStack(alignment: .leading, spacing: 3) {
            let events = device.events ?? []
            if events.isEmpty { Text("Nothing is noted about it.").foregroundStyle(.secondary) }
            ForEach(Array(events.enumerated()), id: \.offset) { _, e in
                HStack(alignment: .firstTextBaseline, spacing: 10) {
                    Text(Self.exact(e.timestamp)).foregroundStyle(.secondary).monospacedDigit()
                    Text([e.outcome.text, e.shareSlug, e.method].compactMap { $0 }.joined(separator: " · "))
                    Spacer(minLength: 0)
                }
            }
        }
        .font(.caption)
        .padding(.leading, 24)
    }

    static func exact(_ unix: Int64) -> String {
        let f = DateFormatter()
        f.dateStyle = .short
        f.timeStyle = .medium
        return f.string(from: Date(timeIntervalSince1970: TimeInterval(unix)))
    }
}

/// Let a device in, or keep it out.
struct DeviceButtons: View {
    @Environment(AppModel.self) private var model
    let device: ShareDevice
    @State private var asking = false

    var body: some View {
        HStack(spacing: 6) {
            if !device.allowed {
                Button("Allow") {
                    if device.network == .public { asking = true } else { allow() }
                }
                .buttonStyle(.borderedProminent)
                .help("This device may then sign in with the user name and the password of a folder.")
            }
            if device.allowed || device.standing == .waiting {
                Button(device.isConnected ? "Block & Disconnect" : "Block") {
                    Task { await model.askSharing(.block(device.ip)) }
                }
                .help("Its connections end at once, and it cannot connect again before you allow it.")
            }
        }
        .controlSize(.small)
        .confirmationDialog("Allow a device from the internet?", isPresented: $asking) {
            Button("Allow \(device.ip)", action: allow)
        } message: {
            Text("This address is not in your own network. Allow it only if you know whose device it is.")
        }
    }

    private func allow() { Task { await model.askSharing(.allow(device.ip)) } }
}

/// Who may connect, before anybody is asked for a password.
private struct SharingAccessCard: View {
    @Environment(AppModel.self) private var model
    let state: SharingState
    @State private var address = ""
    @State private var network: ShareNetwork?

    var body: some View {
        Card("Who may connect", symbol: "person.badge.shield.checkmark.fill", tint: .mint) {
            VStack(alignment: .leading, spacing: 10) {
                Picker("Who may connect", selection: Binding(
                    get: { state.aclMode },
                    set: { m in Task { await model.askSharing(.set(SharingChange(aclMode: m))) } }
                )) {
                    ForEach(ShareAccess.allCases) { Text($0.title).tag($0) }
                }
                .pickerStyle(.radioGroup).labelsHidden()
                Text(state.aclMode == .allowlist
                    ? "Other devices are turned away before they can try a password."
                    : "Every device in your networks can try a password. Devices from the internet are always turned away.")
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                if state.aclMode == .allowlist {
                    rules("Allowed", state.allowlist, .mint, none: "No device is allowed yet.")
                }
                if !state.blocklist.isEmpty || state.aclMode == .blocklist {
                    rules("Blocked", state.blocklist, .rose, none: "No device is blocked.")
                }
                HStack(spacing: 8) {
                    TextField("Address or network, such as 192.168.1.30 or 192.168.1.0/24", text: $address)
                        .textFieldStyle(.roundedBorder)
                    if state.aclMode == .allowlist {
                        Button("Allow Address") { add(SharingAsk.allow) }.disabled(empty)
                    }
                    Button("Block Address") { add(SharingAsk.block) }.disabled(empty)
                }
                if state.aclMode == .allowlist, !lan.isEmpty {
                    FlowLayout(spacing: 8) {
                        ForEach(lan) { n in
                            Button("Allow All Devices in \(n.title(model.sharing.names))…") { network = n }
                        }
                    }
                    .controlSize(.small)
                }
            }
        }
        .confirmationDialog("Allow all devices in \(network?.title(model.sharing.names) ?? "this network")?",
                            isPresented: Binding(get: { network != nil }, set: { if !$0 { network = nil } }), presenting: network)
        { n in
            Button("Allow All Devices") { Task { await model.askSharing(.allowNetwork(n.interface)) } }
        } message: { n in
            Text("Every device in \(n.addresses.map(\.network).joined(separator: " and ")) can then try to sign in. Networks in other places, such as a café, often have the same addresses, and then it counts there too. Every device still needs the user name and the password.")
        }
    }

    private var empty: Bool { address.trimmingCharacters(in: .whitespaces).isEmpty }
    private var lan: [ShareNetwork] { state.networks.filter { $0.used && $0.kind != .thisMac } }

    private func add(_ ask: (String) -> SharingAsk) {
        let a = ask(address.trimmingCharacters(in: .whitespaces))
        Task {
            do {
                try await model.changeSharing(a)
                address = ""
            } catch {
                model.show(error)
            }
        }
    }

    @ViewBuilder
    private func rules(_ title: String, _ all: [String], _ tint: Tint, none: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Text(title).foregroundStyle(.secondary).frame(width: 60, alignment: .leading)
            if all.isEmpty {
                Text(none).foregroundStyle(.secondary)
            } else {
                FlowLayout(spacing: 6) {
                    ForEach(all, id: \.self) { r in
                        HStack(spacing: 5) {
                            Text(r).font(.caption.monospaced())
                            Button { Task { await model.askSharing(.removeRule(r)) } } label: {
                                Image(systemName: "xmark").font(.system(size: 8, weight: .bold))
                            }
                            .buttonStyle(.plain)
                            .accessibilityLabel("Remove \(r)")
                            .help("Remove this rule")
                        }
                        .foregroundStyle(tint.base)
                        .padding(.horizontal, 8).padding(.vertical, 3)
                        .background(Capsule().fill(tint.base.opacity(0.14)))
                    }
                }
            }
        }
    }
}

/// By which networks, on which port, and with which certificate.
private struct SharingAddressCard: View {
    @Environment(AppModel.self) private var model
    let state: SharingState
    @State private var port = ""
    @State private var renewing = false

    var body: some View {
        Card("Address and security", symbol: "network", tint: .peach) {
            VStack(alignment: .leading, spacing: 12) {
                networks
                Divider()
                HStack(spacing: 8) {
                    Text("Port").foregroundStyle(.secondary)
                    TextField("Port", text: $port).textFieldStyle(.roundedBorder).labelsHidden().frame(width: 76)
                        .onSubmit(setPort)
                    Button("Change Port", action: setPort).disabled(newPort == nil)
                    Spacer(minLength: 0)
                }
                .help("A number from 1024 to 65535. It is a part of every address.")
                Divider()
                if let c = state.certificate { certificate(c) }
                OlderEncryptionSwitch(isOn: state.allowTls12)
                Toggle(isOn: Binding(
                    get: { state.advertiseBonjour },
                    set: { on in set(SharingChange(advertiseBonjour: on)) }
                )) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Announce it in the local network (Bonjour)")
                        Text("Some apps find this Mac by themselves then. Everybody in the network can see its name and that it shares something. macOS asks once whether LockTight may do that.")
                            .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                        if let p = state.bonjourProblem {
                            Label(p, systemImage: "exclamationmark.triangle.fill").font(.caption).foregroundStyle(Tint.butter.base)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                }
            }
        }
        .onAppear { port = String(state.port) }
        .onChange(of: state.port) { port = String(state.port) }
    }

    private func set(_ c: SharingChange) { Task { await model.askSharing(.set(c)) } }

    private var newPort: Int? {
        guard let p = Int(port.trimmingCharacters(in: .whitespaces)), p != state.port, (1024...65535).contains(p) else { return nil }
        return p
    }

    private func setPort() {
        guard let p = newPort else { return }
        Task {
            await model.askSharing(.set(SharingChange(port: p)))
            // A port that is taken was refused.
            port = String(model.sharing.state?.port ?? state.port)
        }
    }

    private var networks: some View {
        VStack(alignment: .leading, spacing: 8) {
            Toggle("Use every local network and VPN of this Mac", isOn: Binding(
                get: { state.bindInterfaces.isEmpty },
                set: { all in
                    let used = state.networks.filter(\.used).map(\.interface)
                    set(SharingChange(bindInterfaces: all ? [] : used))
                }
            ))
            // Without a network there would be nothing to choose from.
            .disabled(state.bindInterfaces.isEmpty && !state.networks.contains(where: \.used))
            ForEach(state.networks) { n in
                HStack(alignment: .top, spacing: 8) {
                    if !state.bindInterfaces.isEmpty { choice(n.interface, n.title(model.sharing.names)) }
                    VStack(alignment: .leading, spacing: 2) {
                        Text(n.title(model.sharing.names)).foregroundStyle(n.used ? .primary : .secondary)
                        ForEach(n.addresses, id: \.ip) { a in
                            HStack(spacing: 6) {
                                Text(a.ip).font(.caption.monospaced()).foregroundStyle(.secondary).textSelection(.enabled)
                                if let e = a.error {
                                    Text(e).font(.caption).foregroundStyle(Tint.rose.base).fixedSize(horizontal: false, vertical: true)
                                }
                            }
                        }
                        if !n.used, state.bindInterfaces.isEmpty {
                            Text("Not used, because only this Mac is in it. You can choose it by hand.")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                    }
                }
                .padding(.leading, 20)
            }
            ForEach(gone, id: \.self) { i in
                HStack(spacing: 8) {
                    choice(i, i)
                    Text("\(model.sharing.names[i] ?? i) (not connected now)").foregroundStyle(.secondary)
                }
                .padding(.leading, 20)
            }
        }
    }

    /// Chosen connections that this Mac does not have now.
    private var gone: [String] { state.bindInterfaces.filter { i in !state.networks.contains { $0.interface == i } } }

    private func choice(_ interface: String, _ title: String) -> some View {
        let chosen = state.bindInterfaces.contains(interface)
        return Toggle("Use \(title)", isOn: Binding(
            get: { chosen },
            set: { on in
                set(SharingChange(bindInterfaces: on ? state.bindInterfaces + [interface] : state.bindInterfaces.filter { $0 != interface }))
            }
        ))
        .labelsHidden()
        // None at all would mean every one of them.
        .disabled(chosen && state.bindInterfaces.count == 1)
    }

    private func certificate(_ c: ShareCertificate) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            HStack {
                Text("Fingerprint of this Mac's certificate (SHA-256)")
                Spacer(minLength: 8)
                CopyButton(text: c.fingerprint)
                Button("New Certificate…") { renewing = true }.controlSize(.small)
            }
            Text(FingerprintText.lines(c.fingerprint)).font(.caption.monospaced()).textSelection(.enabled)
            Text("This Mac made the certificate itself, so a device warns about it the first time. If the fingerprint there is this one, nobody is in between. It is valid until \(Fmt.date(c.expiresAt)).")
                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }
        .modifier(NewCertificateDialog(shown: $renewing))
    }
}

/// Lets in programs that do not have TLS 1.3 (docs/LOCAL_SHARING.md, section 10).
private struct OlderEncryptionSwitch: View {
    @Environment(AppModel.self) private var model
    /// Nil: an earlier version opened this vault, and it cannot do this.
    let isOn: Bool?
    @State private var asking = false

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            HStack(spacing: 6) {
                Toggle("Allow older encryption (TLS 1.2)", isOn: Binding(
                    get: { isOn == true },
                    set: { on in
                        if on, !model.settings.tls12NoteHidden { asking = true } else { set(on) }
                    }
                ))
                .disabled(isOn == nil)
                InfoButton(label: "About older encryption") { OlderEncryptionInfo() }
            }
            Text(isOn == nil
                ? "An earlier version of LockTight has opened this vault. Lock it and unlock it again to use this."
                : "Only for programs that cannot connect without it, such as Finder on a Mac. All others keep the newer encryption.")
                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                .padding(.leading, 19)
        }
        .confirmationDialog("Allow older encryption (TLS 1.2)?", isPresented: $asking) {
            Button("Allow TLS 1.2") { set(true) }
        } message: {
            Text("\(OlderEncryptionInfo.issue)\n\nThis is only about programs without TLS 1.3, such as Finder on a Mac. All others keep the newer encryption.")
        }
        // macOS remembers this only together with the other button. Cancel changes nothing.
        .dialogSuppressionToggle("Don't show again", isSuppressed: Bindable(model.settings).tls12NoteHidden)
    }

    private func set(_ on: Bool) { Task { await model.askSharing(.set(SharingChange(allowTls12: on))) } }
}

/// What the (i) beside the switch says.
struct OlderEncryptionInfo: View {
    static let issue = "TLS 1.2 is still regarded as safe today, but it does not protect against quantum computers. Somebody who records a connection now could read it later with one."

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Older encryption (TLS 1.2)").font(.headline)
            Text("Shared folders use TLS 1.3. A program that only has TLS 1.2 cannot connect. With this switch it can.")
            part("The issue", [Self.issue + " TLS 1.3 can protect against that, if the program supports it.",
                               "The name and the addresses of this Mac can be read on the way, too."])
            part("Turn it on for", [
                "Finder on a Mac, with Go > Connect to Server. macOS 27.3 still needs it.",
                "VLC 3 on a Mac.",
                "Some apps on older devices, such as a TV with Android 9 or earlier.",
            ])
            part("Leave it off for", ["Infuse, Safari, the Files app of GNOME (Linux), rclone, Cyberduck and WinSCP. They have TLS 1.3."])
            Text("When you turn it off, connections with TLS 1.2 end at once.").foregroundStyle(.secondary)
        }
        .font(.callout)
        .fixedSize(horizontal: false, vertical: true)
        .frame(width: 330, alignment: .leading)
        .padding(16)
    }

    private func part(_ title: String, _ lines: [String]) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title).fontWeight(.semibold)
            ForEach(lines, id: \.self) { l in
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    if lines.count > 2 { Text(verbatim: "•").foregroundStyle(.secondary).accessibilityHidden(true) }
                    Text(l)
                }
            }
        }
    }
}

enum FingerprintText {
    /// In two lines, as the 32 pairs do not fit into one.
    static func lines(_ f: String) -> String {
        let pairs = f.split(separator: ":")
        guard pairs.count == 32 else { return f }
        return pairs[..<16].joined(separator: ":") + "\n" + pairs[16...].joined(separator: ":")
    }
}

private struct SharingEndCard: View {
    @Environment(AppModel.self) private var model
    let state: SharingState

    var body: some View {
        Card("When sharing ends", symbol: "moon.zzz.fill", tint: .slate) {
            VStack(alignment: .leading, spacing: 10) {
                Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 12, verticalSpacing: 10) {
                    GridRow {
                        Text("When the vault is locked")
                        Picker("When the vault is locked", selection: Binding(
                            get: { state.lockBehavior },
                            set: { b in set(SharingChange(lockBehavior: b)) }
                        )) {
                            ForEach(ShareLockBehavior.allCases) { Text($0.title).tag($0) }
                        }
                        .labelsHidden()
                    }
                    GridRow {
                        Text("When no device uses it")
                        Picker("When no device uses it", selection: Binding(
                            get: { state.idleAutoOffMinutes },
                            set: { m in set(SharingChange(idleAutoOffMinutes: m)) }
                        )) {
                            ForEach(idleChoices, id: \.self) { Text(Self.idleTitle($0)).tag($0) }
                        }
                        .labelsHidden()
                    }
                }
                Toggle(isOn: Binding(
                    get: { state.preventIdleSleep },
                    set: { on in set(SharingChange(preventIdleSleep: on)) }
                )) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Keep this Mac awake while sharing is on")
                        Text(neverLocks
                            ? "The display can still turn off. A MacBook still sleeps when you close its lid."
                            : "This needs a vault that never locks by itself. You can choose that in Settings, under Lock automatically.")
                            .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    }
                }
                .disabled(!neverLocks && !state.preventIdleSleep)
                Text("Locking the vault, quitting LockTight and sleep end every connection at once.\(neverLocks ? "" : " The automatic lock waits while a device copies files.")")
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            .fixedSize(horizontal: false, vertical: true)
        }
    }

    private var neverLocks: Bool { model.settings.autoLockMinutes == nil }
    private func set(_ c: SharingChange) { Task { await model.askSharing(.set(c)) } }

    private var idleChoices: [Int] {
        let usual = [30, 60, 240, 0]
        return usual.contains(state.idleAutoOffMinutes) ? usual : [state.idleAutoOffMinutes] + usual
    }

    static func idleTitle(_ minutes: Int) -> String {
        switch minutes {
        case 0: return "Leave Sharing On"
        case 60: return "Turn Off After 1 Hour"
        case let m where m % 60 == 0: return "Turn Off After \(m / 60) Hours"
        case let m: return "Turn Off After \(m) Minutes"
        }
    }
}

/// Sharing in the menu bar window: what is on, and the button that ends it.
struct SharingMenuRow: View {
    @Environment(AppModel.self) private var model
    let open: () -> Void

    var body: some View {
        if let s = model.status?.sharing, s.on || s.notice {
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 8) {
                    Image(systemName: Section.sharing.symbol).foregroundStyle(s.on ? Tint.mint.base : Tint.peach.base)
                    Text(s.on ? "Sharing \(s.text)" : "Local sharing needs a look")
                        .font(.callout).fixedSize(horizontal: false, vertical: true)
                    Spacer(minLength: 0)
                    if s.on {
                        Button("Turn Off") { Task { await model.turnOffSharing() } }
                            .help("Ends local sharing and every connection at once.")
                    } else {
                        Button("Show", action: open)
                    }
                }
                if s.waiting > 0 {
                    Button(action: open) {
                        Label(s.waiting == 1 ? "A new device wants to connect…" : "\(s.waiting) new devices want to connect…",
                              systemImage: "questionmark.circle.fill").font(.caption)
                    }
                    .buttonStyle(.borderless).foregroundStyle(Tint.peach.base)
                }
            }
            .controlSize(.small)
            .padding(8)
            .background(RoundedRectangle(cornerRadius: 8, style: .continuous).fill(s.on ? Tint.mint.soft : Tint.peach.soft))
        }
    }
}
