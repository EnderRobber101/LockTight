#if DEBUG
import AppKit
import LockTightKit
import SwiftUI

/// The windows of the app, used by the self-test as a person would use them: it finds buttons and
/// fields by what they say, presses them, types, and reads what is shown afterwards.
///
/// The windows are real, and nobody sees them (`hideWindows`). They are read through the interface
/// that VoiceOver uses. For its own windows an app needs no permission for that, and other apps
/// cannot be reached with it.
@MainActor
final class Hands {
    let window: NSWindow
    private var name: String

    init<V: View>(_ name: String, _ view: V, size: NSSize) {
        self.name = name
        window = NSWindow(contentRect: NSRect(origin: .zero, size: size),
                          styleMask: [.titled, .closable, .resizable], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.title = name
        window.contentView = NSHostingView(rootView: view)
        Hands.hide(window)
        window.orderFrontRegardless()
    }

    struct Thing {
        let element: AXUIElement
        let role: String
        let text: String
        let enabled: Bool
    }

    /// Everything that is shown, from top to bottom: in the front sheet or dialog, else in the
    /// window. On the main thread: for the app's own windows macOS calls straight into them.
    func things() -> [Thing] {
            Hands.seen = Hands.seen || NSApp.windows.contains { $0.isVisible && $0.alphaValue > 0 }
            func get(_ e: AXUIElement, _ a: String) -> CFTypeRef? {
                var v: CFTypeRef?
                return AXUIElementCopyAttributeValue(e, a as CFString, &v) == .success ? v : nil
            }
            var out: [Thing] = []
            func walk(_ e: AXUIElement, _ depth: Int) {
                guard depth < 60 else { return }
                let role = get(e, "AXRole") as? String ?? ""
                if role == "AXSheet" { out = [] } // what is behind it cannot be used
                var text = ["AXTitle", "AXDescription", "AXValue"].compactMap { get(e, $0) as? String }
                    .filter { !$0.isEmpty }.joined(separator: " | ")
                // A switch in a form has its label next to it.
                if text.isEmpty, Hands.pressable.contains(role), let l = get(e, "AXTitleUIElement") {
                    text = get(l as! AXUIElement, "AXValue") as? String ?? ""
                }
                out.append(Thing(element: e, role: role, text: text, enabled: get(e, "AXEnabled") as? Bool ?? true))
                let inside = get(e, "AXChildren") as? [AXUIElement] ?? []
                let sheet = inside.last { get($0, "AXRole") as? String == "AXSheet" }
                for c in sheet.map({ [$0] }) ?? inside { walk(c, depth + 1) }
            }
            let app = AXUIElementCreateApplication(getpid())
            for w in get(app, "AXWindows") as? [AXUIElement] ?? [] where get(w, "AXTitle") as? String == name {
                walk(w, 0)
            }
            return out
    }

    func dump() -> String {
        things().filter { !$0.text.isEmpty || $0.role == "AXTextField" }
            .map { "\($0.role)\($0.enabled ? "" : " (off)"): \($0.text)" }.joined(separator: "\n")
    }

    private func find(_ secs: Double, _ ok: (Thing) -> Bool) async -> Thing? {
        let end = Date().addingTimeInterval(secs)
        repeat {
            if let t = things().first(where: ok) { return t }
            try? await Task.sleep(nanoseconds: 100_000_000)
        } while Date() < end
        return nil
    }

    /// Is `text` shown, now or soon?
    func shows(_ text: String, within secs: Double = 10) async -> Bool {
        await find(secs) { $0.text.contains(text) } != nil
    }

    static let pressable: Set = ["AXButton", "AXLink", "AXCheckBox", "AXRadioButton", "AXMenuButton", "AXDisclosureTriangle"]

    /// Press the button whose text begins with `label`, once it can be pressed.
    /// `nth`: of those that say the same.
    func press(_ label: String, nth n: Int = 0, within secs: Double = 10) async -> Bool {
        var seen = 0
        var inSheet = false
        guard let t = await find(secs, { t in
            if t.role == "AXWindow" { inSheet = false }
            if t.role == "AXSheet" { inSheet = true }
            guard t.enabled, Hands.pressable.contains(t.role), t.text.hasPrefix(label) else {
                if t.role == "AXWindow" { seen = 0 }
                return false
            }
            seen += 1
            return seen == n + 1
        }) else { return false }
        if await act({ AXUIElementPerformAction(t.element, "AXPress" as CFString) }) { return true }
        // The button of a dialog goes with its dialog, before macOS has the answer.
        return !things().contains { $0.role == "AXSheet" } && inSheet
    }

    /// Type into the `n`th field that is shown. A window that just opened may not take text yet.
    func type(_ text: String, field n: Int = 0) async -> Bool {
        for _ in 0..<20 {
            let fields = things().filter { $0.role == "AXTextField" || $0.role == "AXTextArea" }
            if n < fields.count {
                let e = fields[n].element
                // A field takes text only once it is being edited.
                _ = await act { AXUIElementSetAttributeValue(e, "AXFocused" as CFString, kCFBooleanTrue) }
                let set = await act { AXUIElementSetAttributeValue(e, "AXValue" as CFString, text as CFString) }
                var v: CFTypeRef?
                // A field for a passphrase answers with as many dots.
                if set, AXUIElementCopyAttributeValue(e, "AXValue" as CFString, &v) == .success,
                   (v as? String)?.count == text.count { return true }
            }
            try? await Task.sleep(nanoseconds: 100_000_000)
        }
        return false
    }

    /// Choose an entry of a menu or of a list of choices by how it begins. The menu is not opened:
    /// it would show up on the screen and take the keyboard from whoever is working there.
    func pick(_ item: String, within secs: Double = 10) async -> Bool {
        func lists(_ v: NSView) -> [NSPopUpButton] { (v as? NSPopUpButton).map { [$0] } ?? v.subviews.flatMap(lists) }
        let end = Date().addingTimeInterval(secs)
        repeat {
            var front = window
            while let s = front.attachedSheet { front = s }
            for list in (front.contentView.map(lists) ?? []).filter(\.isEnabled) {
                guard let menu = list.menu else { continue }
                // SwiftUI fills it when it is about to open.
                let fill = NSSelectorFromString("popUpButtonCell:willShowMenu:")
                if let d = menu.delegate as? NSObject, d.responds(to: fill) { d.perform(fill, with: list.cell, with: menu) }
                if let i = menu.items.firstIndex(where: { $0.title.hasPrefix(item) && $0.isEnabled }) {
                    menu.performActionForItem(at: i)
                    try? await Task.sleep(nanoseconds: 300_000_000)
                    return true
                }
            }
            try? await Task.sleep(nanoseconds: 100_000_000)
        } while Date() < end
        return false
    }

    /// The mouse comes to the (i) with this name, or it leaves it.
    func hover(_ label: String, _ isThere: Bool) -> Bool {
        func icons(_ v: NSView) -> [InfoIcon] { (v as? InfoIcon).map { [$0] } ?? v.subviews.flatMap(icons) }
        guard let icon = window.contentView.map(icons)?.first(where: { $0.accessibilityLabel() == label }),
              let e = NSEvent.enterExitEvent(with: isThere ? .mouseEntered : .mouseExited, location: .zero, modifierFlags: [],
                                             timestamp: ProcessInfo.processInfo.systemUptime, windowNumber: window.windowNumber,
                                             context: nil, eventNumber: 0, trackingNumber: 0, userData: nil)
        else { return false }
        if isThere { icon.mouseEntered(with: e) } else { icon.mouseExited(with: e) }
        return true
    }

    /// Was there a moment in which somebody could have seen a window of this test?
    private(set) static var seen = false

    /// Keep every window of this process out of sight, and let clicks go through it. A place beside the
    /// screen is not enough: macOS moves a window back when it opens, and its dialogs with it.
    static func hideWindows() {
        let alpha = #selector(setter: NSWindow.alphaValue), order = #selector(NSWindow.order(_:relativeTo:))
        guard let setAlpha = class_getInstanceMethod(NSWindow.self, alpha),
              let open = class_getInstanceMethod(NSWindow.self, order) else { return }
        typealias SetAlpha = @convention(c) (NSWindow, Selector, CGFloat) -> Void
        typealias Open = @convention(c) (NSWindow, Selector, Int, Int) -> Void
        let realSetAlpha = unsafeBitCast(method_getImplementation(setAlpha), to: SetAlpha.self)
        let realOpen = unsafeBitCast(method_getImplementation(open), to: Open.self)
        // Sheets and dialogs fade in, so it has to stay that way.
        let clear: @convention(block) (NSWindow, CGFloat) -> Void = { w, _ in realSetAlpha(w, alpha, 0) }
        let unseen: @convention(block) (NSWindow, Int, Int) -> Void = { w, how, other in
            MainActor.assumeIsolated { hide(w) }
            realOpen(w, order, how, other)
        }
        method_setImplementation(setAlpha, imp_implementationWithBlock(clear))
        method_setImplementation(open, imp_implementationWithBlock(unseen))
    }

    private static func hide(_ w: NSWindow) {
        w.alphaValue = 0
        w.ignoresMouseEvents = true
    }

    /// Choose the row of the list at the side that says `label`.
    func choose(_ label: String) async -> Bool {
        var row: AXUIElement?
        for t in things() {
            if t.role == "AXRow" { row = t.element }
            if let r = row, t.role == "AXStaticText", t.text == label || t.text.hasPrefix(label + " | ") {
                return await act { AXUIElementSetAttributeValue(r, "AXSelected" as CFString, kCFBooleanTrue) }
            }
        }
        return false
    }

    /// The answer to the next dialogs for choosing a file or folder. macOS shows those in a
    /// process of its own, where nothing can be pressed from here.
    static var picks: [URL] = []

    static func answerFileDialogs() {
        for panel in [NSOpenPanel(), NSSavePanel()] {
            let c: AnyClass = object_getClass(panel)!
            func replace(_ s: Selector, _ block: Any) {
                guard let m = class_getInstanceMethod(c, s) else { return }
                class_replaceMethod(c, s, imp_implementationWithBlock(block), method_getTypeEncoding(m))
            }
            let run: @convention(block) (AnyObject) -> Int = { _ in
                MainActor.assumeIsolated { picks.isEmpty ? NSApplication.ModalResponse.cancel : .OK }.rawValue
            }
            let one: @convention(block) (AnyObject) -> NSURL? = { _ in
                MainActor.assumeIsolated { picks.first as NSURL? }
            }
            let all: @convention(block) (AnyObject) -> NSArray = { _ in
                MainActor.assumeIsolated { picks as NSArray }
            }
            replace(#selector(NSSavePanel.runModal), run)
            replace(NSSelectorFromString("URL"), one)
            replace(NSSelectorFromString("URLs"), all)
        }
    }

    private func act(_ f: () -> AXError) async -> Bool {
        let r = f()
        try? await Task.sleep(nanoseconds: 300_000_000)
        return r == .success
    }
}
#endif
