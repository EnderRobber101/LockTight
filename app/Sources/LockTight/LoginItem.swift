import LockTightKit
import ServiceManagement
import SwiftUI

/// Whether macOS opens LockTight at login. Automatic uploads and scheduled backups run only while
/// it is open.
@MainActor
@Observable
final class LoginItem {
    enum State { case on, off, needsApproval }

    private(set) var state: State = .off
    private(set) var problem: String?
    /// LockTight runs from its disk image, or macOS runs it from a hidden read-only place because it
    /// was never moved after the download. It cannot be opened at login from there.
    let misplaced: Bool
    /// For the self-tests and pictures, which leave this Mac's login items alone.
    @ObservationIgnored private let pretends: Bool

    init() {
        pretends = CommandLine.arguments.contains("--selftest")
        misplaced = (try? Bundle.main.bundleURL.resourceValues(forKeys: [.volumeIsReadOnlyKey]))?.volumeIsReadOnly ?? false
        refresh()
    }

    init(pretend state: State, misplaced: Bool = false) {
        (pretends, self.misplaced, self.state) = (true, misplaced, state)
    }

    /// It can also be changed in System Settings.
    func refresh() {
        guard !pretends else { return }
        state = switch SMAppService.mainApp.status {
        case .enabled: .on
        case .requiresApproval: .needsApproval
        default: .off
        }
    }

    func set(_ on: Bool) {
        problem = nil
        guard !pretends else {
            state = on ? .on : .off
            return
        }
        do {
            if on {
                try SMAppService.mainApp.register()
            } else {
                try SMAppService.mainApp.unregister()
            }
        } catch {
            problem = "macOS did not allow it: \(error.localizedDescription)"
        }
        refresh()
        if state == .needsApproval { problem = nil }
    }
}

struct OpenAtLoginToggle: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        let login = model.login
        Toggle("Open LockTight when you log in", isOn: Binding(
            get: { login.state != .off },
            set: { login.set($0) }
        ))
        .onAppear { login.refresh() }
        LoginProblem()
        Text("Automatic uploads and scheduled backups run only while LockTight is open. At login it opens locked, in the menu bar, without a window.")
            .font(.caption).foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
    }
}

/// What still keeps LockTight from being opened at login.
struct LoginProblem: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        if model.login.state == .needsApproval {
            HStack {
                Text("macOS waits for you to allow it under Login Items.")
                    .font(.caption).foregroundStyle(Tint.peach.base)
                    .fixedSize(horizontal: false, vertical: true)
                Button("Open Login Items…") { SMAppService.openSystemSettingsLoginItems() }.controlSize(.small)
            }
        } else if let p = model.login.problem {
            Text(p).font(.caption).foregroundStyle(Tint.peach.base)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

/// Next to a schedule, while nothing opens LockTight at login.
struct LoginHint: View {
    @Environment(AppModel.self) private var model
    /// What runs only while LockTight is open.
    let what: String

    var body: some View {
        Group {
            if model.login.state == .off {
                HStack(alignment: .firstTextBaseline) {
                    Label("\(what) run only while LockTight is open, and it does not open when you log in.", systemImage: "power")
                        .font(.caption).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    Spacer()
                    Button("Open at Login") { model.login.set(true) }.controlSize(.small)
                }
            }
            LoginProblem()
        }
        .onAppear { model.login.refresh() }
    }
}

/// Asked once, on Overview.
struct LoginCard: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        if model.login.state == .off, !model.login.misplaced, !model.settings.askedAboutLogin,
           model.settings.autoUploadEnabled || model.backups.status != nil {
            Card("Open LockTight when you log in?", symbol: "power", tint: .sky) {
                Text("Automatic uploads and scheduled backups run only while LockTight is open. At login it opens locked, in the menu bar, without a window.")
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                LoginProblem()
                HStack {
                    Spacer()
                    Button("No Thanks") { model.settings.askedAboutLogin = true }
                    Button("Open at Login") {
                        model.login.set(true)
                        if model.login.state != .off { model.settings.askedAboutLogin = true }
                    }
                    .buttonStyle(.borderedProminent)
                }
            }
            .onAppear { model.login.refresh() }
        }
    }
}

/// LockTight was opened without installing it first.
struct MisplacedCard: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        if model.login.misplaced {
            Card("Move LockTight to Applications", symbol: "arrow.down.app.fill", tint: .peach) {
                Text("LockTight runs from the disk image it came in. Quit it, drag it into the Applications folder, and open it from there. From here it cannot open when you log in, and it stops when the disk image is ejected.")
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }
}
