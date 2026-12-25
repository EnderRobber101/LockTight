import AppKit
import UserNotifications

/// macOS notifications for results that arrive while no LockTight window is in front
/// (a finished upload, check, repair or backup). In-app banners cover the rest.
@MainActor
enum Notifier {
    private static var asked = false

    /// Notifications need a real app bundle; `swift run`, the self-test and snapshots have none.
    static var available: Bool {
        Bundle.main.bundleURL.pathExtension == "app" && Bundle.main.bundleIdentifier != nil
            && ProcessInfo.processInfo.environment["LOCKTIGHT_NO_NOTIFICATIONS"] == nil
    }

    /// What was posted last, for the self-tests.
    private(set) static var last = ""

    static func post(_ title: String, _ body: String, force: Bool = false) {
        last = "\(title): \(body)"
        guard available, force || !NSApp.isActive else { return }
        let center = UNUserNotificationCenter.current()
        let send = {
            let c = UNMutableNotificationContent()
            c.title = title
            c.body = body
            center.add(UNNotificationRequest(identifier: UUID().uuidString, content: c, trigger: nil))
        }
        if asked {
            send()
            return
        }
        asked = true
        center.requestAuthorization(options: [.alert, .sound]) { granted, _ in
            if granted { send() }
        }
    }
}
