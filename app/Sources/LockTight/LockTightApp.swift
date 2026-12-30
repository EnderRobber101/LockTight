import AppKit
import LockTightKit
import SwiftUI

@main
enum Entry {
    static func main() {
        let args = CommandLine.arguments
        if let i = args.firstIndex(of: "--snapshot"), i + 1 < args.count {
            if i + 2 < args.count { Snapshot.only = args[i + 2] }
            Snapshot.run(into: URL(fileURLWithPath: args[i + 1]))
            return
        }
        if args.contains("--selftest") {
            SelfTest.run()
        }
        LockTightApp.main()
    }
}

struct LockTightApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate

    var body: some Scene {
        MenuBarExtra {
            MenuContent().environment(delegate.model)
        } label: {
            MenuBarIcon().environment(delegate.model)
        }
        .menuBarExtraStyle(.window)

        Window("LockTight", id: "main") {
            MainWindow().environment(delegate.model)
        }
        .defaultSize(width: 900, height: 620)

        Window("Backups", id: "backups") {
            BackupsWindow().environment(delegate.model)
        }
        .defaultSize(width: 760, height: 720)

        Settings {
            SettingsView().environment(delegate.model)
        }
    }
}

/// The icon in the menu bar. It is always there, so it also opens the main window when the app asks.
struct MenuBarIcon: View {
    @Environment(AppModel.self) private var model
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        HStack(spacing: 4) {
            Image(systemName: model.menuSymbol)
            if let t = model.menuText { Text(t) }
        }
        .onChange(of: model.windowRequests, initial: true) { _, n in
            guard n > 0 else { return }
            NSApp.activate(ignoringOtherApps: true)
            openWindow(id: "main")
        }
    }
}

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    let model = AppModel()

    func applicationDidFinishLaunching(_ notification: Notification) {
        // A menu bar app: no Dock icon (the bundle's Info.plist says the same).
        // LOCKTIGHT_DOCK=1 gives it one, for UI testing tools that only see Dock apps.
        let dock = ProcessInfo.processInfo.environment["LOCKTIGHT_DOCK"] == "1"
        NSApp.setActivationPolicy(dock ? .regular : .accessory)
        Task { await model.start() }
    }

    /// Back from System Settings, for example.
    func applicationDidBecomeActive(_ notification: Notification) {
        Task { await model.checkNotifications() }
    }

    /// Opened again from Finder or Launchpad while it runs.
    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows: Bool) -> Bool {
        if !hasVisibleWindows { model.requestWindow() }
        return true
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        guard model.phase == .unlocked || model.phase == .unlocking else { return .terminateNow }
        if model.quitWouldStopJob, let j = model.job {
            let a = NSAlert()
            a.messageText = "Quit while the \(j.title.lowercased()) is running?"
            a.informativeText = j.kind == "check"
                ? "Quitting locks LockTight and stops the check. You can continue it later without downloading again what was checked."
                : "Quitting locks LockTight and stops the job. Nothing already in the vault is affected; the interrupted part is cleaned up later."
            a.addButton(withTitle: "Keep Running")
            a.addButton(withTitle: "Quit")
            NSApp.activate(ignoringOtherApps: true)
            if a.runModal() == .alertFirstButtonReturn { return .terminateCancel }
        } else if model.quitWouldCutOffCopy, !macIsShuttingDown {
            let a = NSAlert()
            a.messageText = "Quit while files are being copied?"
            a.informativeText = "An app is copying files in the LockTight folder. Quitting locks LockTight, and the copy stops in the middle."
            a.addButton(withTitle: "Keep Running")
            a.addButton(withTitle: "Quit")
            NSApp.activate(ignoringOtherApps: true)
            if a.runModal() == .alertFirstButtonReturn { return .terminateCancel }
        }
        // Lock (unmount) first, then quit.
        Task {
            await model.lockNow()
            NSApp.reply(toApplicationShouldTerminate: true)
        }
        return .terminateLater
    }

    /// Logging out, restarting or shutting down ends the copy anyway.
    private var macIsShuttingDown: Bool {
        NSAppleEventManager.shared().currentAppleEvent?.attributeDescriptor(forKeyword: kAEQuitReason) != nil
    }
}
