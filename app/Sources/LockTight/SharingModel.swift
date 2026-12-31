import AppKit
import LockTightKit
import SwiftUI

/// What the Local Sharing page shows. The mount has the server and the settings, and the passwords
/// are in none of its answers unless somebody asks for one.
@MainActor @Observable
final class SharingModel {
    var state: SharingState?
    var devices = ShareDevices()
    /// Which devices the page shows.
    var query = DeviceQuery()
    /// A change is being made.
    var busy = false
    /// Why the page has nothing to show.
    var problem: String?
    /// What macOS calls the connections of this Mac.
    var names: [String: String] = [:]
    /// The firewall of macOS turns away every other device.
    var firewallBlocks = false
    @ObservationIgnored fileprivate var firewallAsked = Date.distantPast
    /// What the self-test lets the firewall say. The real one belongs to the person who works on this Mac.
    @ObservationIgnored var pretendFirewall: Bool?
    /// Goes up with every change. An answer from before a change is not shown after it.
    @ObservationIgnored fileprivate var changes = 0

    init() {}

    fileprivate func take(_ new: SharingState) {
        if new.networks.contains(where: { names[$0.interface] == nil && $0.kind == .lan }) || names.isEmpty {
            names = ShareNetwork.systemNames()
        }
        if state != new { state = new }
        problem = nil
    }

    fileprivate func forget() {
        changes += 1
        state = nil
        devices = ShareDevices()
        query = DeviceQuery()
        problem = nil
        firewallBlocks = false
        firewallAsked = .distantPast
    }

    /// Devices that were turned away because nobody has allowed them.
    var waiting: [ShareDevice] { devices.items.filter { $0.standing == .waiting } }
}

extension AppModel {
    /// Change something about sharing. The answer is how things are after it.
    func changeSharing(_ ask: SharingAsk) async throws {
        guard let c = control else { throw LTError.notFound("The vault is locked.") }
        sharing.changes += 1
        sharing.busy = true
        defer { sharing.busy = false }
        let new = try await c.send(.sharing(ask), as: SharingState.self, timeout: 30)
        sharing.changes += 1
        sharing.take(new)
        await refreshSharing()
        await poll()
    }

    /// The same for a button: what went wrong is shown at the bottom of the window.
    func askSharing(_ ask: SharingAsk) async {
        do { try await changeSharing(ask) } catch { show(error) }
    }

    func refreshSharing() async {
        guard let c = control, phase == .unlocked else { return }
        let before = sharing.changes
        do {
            let new = try await c.send(.sharing(.state), as: SharingState.self)
            var devices = try await c.send(.sharing(.devices(sharing.query)), as: ShareDevices.self)
            if devices.page > 0, devices.page >= devices.totalPages {
                sharing.query.page = max(0, devices.totalPages - 1)
                devices = try await c.send(.sharing(.devices(sharing.query)), as: ShareDevices.self)
            }
            guard before == sharing.changes else { return }
            sharing.take(new)
            if sharing.devices != devices { sharing.devices = devices }
            await askFirewall()
        } catch {
            if before == sharing.changes, sharing.state == nil { sharing.problem = error.localizedDescription }
        }
    }

    /// Other devices reach the helper, so the firewall is asked about that program. A connection that it
    /// stops never gets to LockTight, so nothing else on the page can tell the person about it.
    private func askFirewall() async {
        func show(_ blocks: Bool) {
            if sharing.firewallBlocks != blocks { sharing.firewallBlocks = blocks }
        }
        if let p = sharing.pretendFirewall { return show(p && sharing.state?.on == true) }
        guard let helper = cli?.binary, sharing.state?.reachesOthers == true else {
            sharing.firewallAsked = .distantPast
            return show(false)
        }
        guard Date().timeIntervalSince(sharing.firewallAsked) > 5 else { return }
        sharing.firewallAsked = Date()
        show(await Firewall.blocks(helper) == true)
    }

    func showDevices(_ q: DeviceQuery) async {
        sharing.query = q
        await refreshSharing()
    }

    func clearDevices() async {
        guard let c = control else { return }
        do {
            try await c.send(.sharing(.clearDevices))
            await refreshSharing()
            await poll()
        } catch {
            show(error)
        }
    }

    func sharePassword(_ id: String) async throws -> String {
        guard let c = control else { throw LTError.notFound("The vault is locked.") }
        return try await c.sharePassword(id)
    }

    /// Turn sharing off. Its connections end at once.
    func turnOffSharing() async {
        await askSharing(.turn(false))
    }

    func forgetSharing() {
        sharing.forget()
        keepAwake(false)
    }

    /// The vault stays unlocked while the Mac sleeps. Nobody is left connected to it then. macOS waits
    /// with sleeping until this returns.
    func endSharingBeforeSleep() {
        guard phase == .unlocked, status?.sharing != nil else { return }
        _ = control?.sendNow(.sharing(.sleep), within: 8)
    }

    func continueSharingAfterSleep() async {
        guard phase == .unlocked, status?.sharing != nil else { return }
        try? await control?.send(.sharing(.awake))
    }

    /// Whether this Mac should stay awake for the devices that use it.
    var sharingKeepsAwake: Bool {
        guard phase == .unlocked, let s = status?.sharing else { return false }
        return s.on && s.keepAwake && settings.autoLockMinutes == nil
    }
}

/// Text for other apps.
@MainActor
enum Clipboard {
    /// What the self-test copied. The clipboard belongs to the person who works on this Mac.
    static var pretend: String?
    static let isTest = CommandLine.arguments.contains("--selftest")

    /// `secret`: apps that keep a history of the clipboard leave it out.
    static func copy(_ text: String, secret: Bool = false) {
        if isTest {
            pretend = text
            return
        }
        let board = NSPasteboard.general
        board.clearContents()
        board.setString(text, forType: .string)
        if secret { board.setString("", forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType")) }
    }
}

/// Copies a text, and says so for a moment.
struct CopyButton: View {
    let text: String
    var secret = false
    var label = "Copy"
    @State private var copied = false

    var body: some View {
        Button(copied ? "Copied" : label) {
            Clipboard.copy(text, secret: secret)
            copied = true
            Task {
                try? await Task.sleep(nanoseconds: 1_500_000_000)
                copied = false
            }
        }
        .controlSize(.small)
    }
}
