import AppKit
import SwiftUI
import UserNotifications

/// macOS notifications for results that arrive while no LockTight window is in front
/// (a finished upload, check, repair or backup). In-app banners cover the rest.
@MainActor
enum Notifier {
    private static var asked = false

    /// A notification with a button. There is never more than one of a kind.
    enum Kind: String {
        /// The vault locks in a few minutes.
        case lockSoon = "lock-soon"
    }

    /// The button of `lockSoon`.
    static let stayUnlocked = "stay-unlocked"

    /// Notifications need a real app bundle; `swift run` has none. A self-test asks macOS for
    /// nothing, and pictures do not depend on this Mac's settings.
    static var available: Bool {
        Bundle.main.bundleURL.pathExtension == "app" && Bundle.main.bundleIdentifier != nil
            && ProcessInfo.processInfo.environment["LOCKTIGHT_NO_NOTIFICATIONS"] == nil
            && !CommandLine.arguments.contains { ["--selftest", "--snapshot"].contains($0) }
    }

    /// What was posted last, and which kinds stand there now, for the self-tests.
    private(set) static var last = ""
    private(set) static var standing: Set<Kind> = []

    private static let answers = NotificationAnswers()
    private static var open: () -> Void = {}
    private static var stay: () -> Void = {}

    /// At the start: what a click on a notification does, and what its button does. Without this,
    /// macOS shows none while a LockTight window is in front, and a click opens nothing.
    static func begin(open: @escaping () -> Void, stayUnlocked: @escaping () -> Void) {
        self.open = open
        stay = stayUnlocked
        guard available else { return }
        let center = UNUserNotificationCenter.current()
        center.delegate = answers
        // On a locked Mac the button asks for the password or Touch ID first.
        let button = UNNotificationAction(identifier: self.stayUnlocked, title: "Stay Unlocked",
                                          options: [.authenticationRequired])
        center.setNotificationCategories([
            UNNotificationCategory(identifier: Kind.lockSoon.rawValue, actions: [button], intentIdentifiers: []),
        ])
    }

    /// Ask macOS whether LockTight may show notifications, before there is one. The first can be the
    /// one that says that the vault is about to lock. macOS shows the question only once.
    static func prepare() async {
        guard available, !asked else { return }
        asked = true
        _ = try? await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound])
    }

    /// For the self-tests.
    static var pretendOff: Bool?
    private(set) static var settingsOpened = 0

    /// LockTight's notifications are turned off in System Settings.
    static func areOff() async -> Bool {
        if let pretendOff { return pretendOff }
        guard available else { return false }
        return await UNUserNotificationCenter.current().notificationSettings().authorizationStatus == .denied
    }

    /// LockTight's page in System Settings → Notifications.
    static func openSettings() {
        settingsOpened += 1
        guard available, let id = Bundle.main.bundleIdentifier,
              let url = URL(string: "x-apple.systempreferences:com.apple.Notifications-Settings.extension?id=\(id)")
        else { return }
        NSWorkspace.shared.open(url)
    }

    /// The person clicked a notification, or its button.
    static func answered(_ action: String) {
        switch action {
        case stayUnlocked: stay()
        case UNNotificationDefaultActionIdentifier: open()
        default: break
        }
    }

    static func post(_ title: String, _ body: String, force: Bool = false, kind: Kind? = nil) {
        last = "\(title): \(body)"
        if let kind { standing.insert(kind) }
        guard available, force || !NSApp.isActive else { return }
        let center = UNUserNotificationCenter.current()
        let send = {
            let c = UNMutableNotificationContent()
            c.title = title
            c.body = body
            if let kind { c.categoryIdentifier = kind.rawValue }
            center.add(UNNotificationRequest(identifier: kind?.rawValue ?? UUID().uuidString, content: c, trigger: nil))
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

    /// It is not true any more.
    static func withdraw(_ kind: Kind) {
        guard standing.remove(kind) != nil, available else { return }
        let center = UNUserNotificationCenter.current()
        center.removePendingNotificationRequests(withIdentifiers: [kind.rawValue])
        center.removeDeliveredNotifications(withIdentifiers: [kind.rawValue])
    }
}

private final class NotificationAnswers: NSObject, UNUserNotificationCenterDelegate {
    func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification,
                                withCompletionHandler done: @escaping (UNNotificationPresentationOptions) -> Void) {
        done([.banner, .list])
    }

    func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse,
                                withCompletionHandler done: @escaping () -> Void) {
        let action = response.actionIdentifier
        DispatchQueue.main.async {
            MainActor.assumeIsolated { Notifier.answered(action) }
            done()
        }
    }
}

/// Said once: this Mac shows no notifications of LockTight.
struct NotificationsCard: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        if model.notificationsOff, !model.settings.askedAboutNotifications {
            Card("Notifications are off for LockTight", symbol: "bell.slash.fill", tint: .peach) {
                Text("LockTight cannot tell you when it is about to lock, when an upload or a backup fails, or when Google Drive is almost full.")
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                HStack {
                    Spacer()
                    Button("No Thanks") { model.settings.askedAboutNotifications = true }
                    Button("Open System Settings…") { Notifier.openSettings() }
                        .buttonStyle(.borderedProminent)
                }
            }
        }
    }
}
