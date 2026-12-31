import LockTightKit
import SwiftUI

struct BannerView: View {
    let banner: Banner
    var dismiss: () -> Void

    var body: some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: banner.isError ? "exclamationmark.triangle.fill" : "info.circle.fill")
                .foregroundStyle(banner.isError ? Tint.peach.base : Tint.sky.base)
            Text(banner.text)
                .font(.callout)
                .fixedSize(horizontal: false, vertical: true)
                .textSelection(.enabled)
            Spacer(minLength: 0)
            Button(action: dismiss) {
                Image(systemName: "xmark").font(.caption.weight(.bold))
            }
            .buttonStyle(.borderless)
            .help("Dismiss")
        }
        .padding(10)
        .background(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .fill(banner.isError ? Tint.peach.soft : Tint.sky.soft)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder((banner.isError ? Tint.peach.base : Tint.sky.base).opacity(0.35), lineWidth: 1)
        )
    }
}

/// Pause, Resume and Stop for a running upload or backup. Stop asks first, in place: a dialog
/// would close the menu bar window it is shown in.
struct TransferControls: View {
    @Environment(AppModel.self) private var model
    let state: TransferState
    /// "upload" or "backup".
    let noun: String
    /// What a stop means for the files.
    let stopNote: String
    let pause: () -> Void
    let resume: () -> Void
    let stop: () -> Void
    @State var asking = false

    var body: some View {
        if asking && (state == .running || state == .pausing || state == .paused) {
            VStack(alignment: .leading, spacing: 6) {
                Text("Stop this \(noun)?").font(.callout.weight(.medium))
                Text(stopNote).font(.caption).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                // One row in the window; two in the narrow menu bar window.
                ViewThatFits(in: .horizontal) {
                    HStack(spacing: 6) {
                        keepButton
                        Spacer(minLength: 0)
                        stopAndPauseMenu
                        stopButton
                    }
                    VStack(alignment: .leading, spacing: 6) {
                        HStack(spacing: 6) {
                            keepButton
                            stopButton
                        }
                        stopAndPauseMenu
                    }
                }
            }
            .padding(8)
            .background(RoundedRectangle(cornerRadius: 8, style: .continuous).fill(Tint.peach.soft))
        } else if state != .fixed && state != .stopping {
            HStack(spacing: 8) {
                if state == .paused {
                    Button(action: resume) { Label("Resume", systemImage: "play.fill") }
                        .buttonStyle(.borderedProminent)
                } else {
                    Button(action: pause) { Label("Pause", systemImage: "pause.fill") }
                        .disabled(state == .pausing)
                        .help("Stops sending and keeps what was sent, so it continues where it was.")
                }
                Button { asking = true } label: { Label("Stop…", systemImage: "stop.fill") }
                Spacer(minLength: 0)
            }
        }
    }

    var keepButton: some View {
        Button("Keep Going") { asking = false }.fixedSize()
    }

    var stopButton: some View {
        Button("Stop", role: .destructive, action: finish).fixedSize()
    }

    @ViewBuilder
    var stopAndPauseMenu: some View {
        if model.hasAutomaticUploads && !model.autoUploadsPaused {
            Menu("Stop and Pause Automatic Uploads") {
                ForEach(AutoUploadPause.allCases) { p in
                    Button(p.label) {
                        model.pauseAutoUploads(p)
                        finish()
                    }
                }
            }
            .fixedSize()
            .help("Stops this \(noun), and nothing uploads by itself until the pause ends. You can still upload by hand.")
        }
    }

    func finish() {
        asking = false
        stop()
    }
}

/// A vault's name while it is typed, with what is wrong with it or where it shows.
struct VaultNameField: View {
    @Binding var name: String

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            TextField("Vault name (optional), such as Family photos", text: $name)
                .textFieldStyle(.roundedBorder)
            if name.count > VaultEntry.maxName {
                Text("At most \(VaultEntry.maxName) characters.").font(.caption).foregroundStyle(Tint.rose.base)
            } else {
                Text("Shown on your Macs, also while the vault is locked. On Google Drive it is encrypted.")
                    .font(.caption).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }
}

/// Google signed LockTight out: what that means, and the button that fixes it. Shown on every
/// page, on the lock page and in the menu until the sign-in works again.
struct SignInCard: View {
    @Environment(AppModel.self) private var model
    var compact = false

    var body: some View {
        if model.googleSignedOut || (compact && model.signInTask != nil) {
            VStack(alignment: .leading, spacing: 8) {
                Label("Google signed LockTight out", systemImage: "person.crop.circle.badge.exclamationmark")
                    .font(compact ? .callout.weight(.semibold) : .headline)
                Text("Sign in again to continue. Until then uploads wait, and nothing is lost.")
                    .font(compact ? .caption : .callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                if let t = model.signInTask {
                    HStack(spacing: 8) {
                        ProgressView().controlSize(.small)
                        Text("Finish signing in in your browser…").font(compact ? .caption : .callout)
                        Spacer(minLength: 0)
                        Button("Cancel") { t.cancel() }
                    }
                } else {
                    Button { model.signInWithGoogle() } label: {
                        Label("Sign In with Google", systemImage: "arrow.right.circle.fill")
                            .frame(maxWidth: compact ? .infinity : nil)
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                }
            }
            .padding(12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(RoundedRectangle(cornerRadius: 10, style: .continuous).fill(Tint.peach.soft))
            .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder(Tint.peach.base.opacity(0.35), lineWidth: 1))
        }
    }
}

/// This Mac's disk is nearly full: changes wait in the LockTight folder until they are uploaded, so
/// uploading is what helps. Shown on every page and in the menu until there is room again.
struct DiskCard: View {
    @Environment(AppModel.self) private var model
    var compact = false
    /// Opens the page that shows what an upload would change, and starts it.
    var upload: (() -> Void)?

    var body: some View {
        if let st = model.status, let d = st.disk, d.needsAttention {
            let tint = d.isFull ? Tint.rose : Tint.peach
            let canUpload = st.stagedItems > 0 && !st.readOnly && st.job?.kind != "commit"
            VStack(alignment: .leading, spacing: 8) {
                Label(d.title, systemImage: "internaldrive.fill")
                    .font(compact ? .callout.weight(.semibold) : .headline)
                Text(d.advice(staged: st.stagedBytes, items: st.stagedItems))
                    .font(compact ? .caption : .callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                if canUpload, let upload {
                    Button(action: upload) {
                        Label("Upload Now…", systemImage: "arrow.up.circle.fill")
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                    .help("Shows exactly what will change in the vault first.")
                }
            }
            .padding(12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(RoundedRectangle(cornerRadius: 10, style: .continuous).fill(tint.soft))
            .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder(tint.base.opacity(0.35), lineWidth: 1))
        }
    }
}

/// What a running upload, check or backup waits for, under its progress bar.
struct TransferWaitLabel: View {
    let wait: TransferWait
    /// Waits as long as it takes (uploads and backups). Other jobs stop after 15 minutes.
    var patient: Bool
    /// A vault job keeps the vault open while it waits.
    var staysUnlocked = false

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            switch wait {
            case .signIn:
                Label("Waiting for you to sign in with Google", systemImage: "person.crop.circle.badge.exclamationmark")
                    .foregroundStyle(Tint.peach.base)
            case .internet(let since):
                Label {
                    Text("Waiting for the Internet connection since \(since, style: .time)")
                } icon: {
                    Image(systemName: "wifi.exclamationmark")
                }
                .foregroundStyle(Tint.peach.base)
            }
            Text(patient
                ? "It continues by itself, however long that takes. What was already sent is not sent again.\(staysUnlocked ? " LockTight stays unlocked until then." : "")"
                : "It continues by itself when the connection is back. After 15 minutes it stops, and nothing half done is kept.")
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .font(.caption)
    }
}

/// "Pause Automatic Uploads" with its choices, or "Resume Automatic Uploads" while they are paused.
struct AutoUploadPauseButton: View {
    @Environment(AppModel.self) private var model
    var compact = false

    var body: some View {
        if model.autoUploadsPaused {
            Button(compact ? "Resume" : "Resume Automatic Uploads") { model.resumeAutoUploads() }
                .help("Uploads by itself again. If an upload time passed meanwhile, it uploads now.")
        } else if model.hasAutomaticUploads {
            Menu(compact ? "Pause" : "Pause Automatic Uploads") {
                ForEach(AutoUploadPause.allCases) { p in
                    Button(p.label) { model.pauseAutoUploads(p) }
                }
            }
            .fixedSize()
            .help("Nothing uploads by itself for a while: no automatic uploads and no scheduled backups. Your schedule stays, and you can still upload by hand.")
        }
    }
}

/// The running job: what, how far, and how much has moved.
struct JobProgressView: View {
    @Environment(AppModel.self) private var model
    let job: JobView
    var compact = false

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                Text(job.title).font(compact ? .callout.weight(.medium) : .headline)
                if let l = job.transferState.label {
                    Text(l).font(.caption)
                        .foregroundStyle(job.transferState == .paused ? Tint.peach.base : .secondary)
                }
                Spacer()
                if let f = job.fraction {
                    Text("\(Int(f * 100))%").monospacedDigit().foregroundStyle(.secondary)
                }
            }
            if let f = job.fraction {
                ProgressView(value: f)
            } else {
                ProgressView().progressViewStyle(.linear)
            }
            if let w = job.wait {
                TransferWaitLabel(wait: w, patient: job.canPause == true, staysUnlocked: true)
            }
            Text(detail).font(.caption).foregroundStyle(.secondary).monospacedDigit()
            if job.transferState == .paused {
                Text("LockTight stays unlocked while an upload is paused.")
                    .font(.caption).foregroundStyle(Tint.peach.base)
                    .fixedSize(horizontal: false, vertical: true)
            }
            TransferControls(
                state: job.kind == "check" ? .fixed : job.transferState, noun: "upload",
                stopNote: job.kind == "commit"
                    ? "What it sent so far is removed again. Your Finder changes stay on this Mac, and the next upload starts over. Pause keeps what was sent."
                    : "What it sent so far is removed again, and none of these files are added to the vault. Pause keeps what was sent.",
                pause: { Task { await model.pauseUpload() } },
                resume: { Task { await model.resumeUpload() } },
                stop: { Task { await model.stopUpload() } })
                .controlSize(compact ? .regular : .large)
                .padding(.top, 4)
        }
    }

    var detail: String {
        var parts: [String] = []
        if !job.phase.isEmpty { parts.append(job.phase) }
        if job.totalFiles > 0 { parts.append("\(job.filesDone)/\(job.totalFiles) files") }
        if job.bytesUploaded > 0 { parts.append("↑ \(Fmt.bytes(job.bytesUploaded))") }
        if job.bytesDownloaded > 0 { parts.append("↓ \(Fmt.bytes(job.bytesDownloaded))") }
        if job.totalBytes > 0, job.kind != "check" {
            parts.append("\(Fmt.bytes(job.bytesRead)) of \(Fmt.bytes(job.totalBytes))")
        } else if job.totalBytes > 0 {
            parts.append("of \(Fmt.bytes(job.totalBytes))")
        }
        return parts.joined(separator: " · ")
    }
}

/// The Pre-Flight Diff: what an upload, commit or repair would change, before it runs.
struct DiffView: View {
    let changes: ChangeSet
    var summary: String

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(summary).font(.headline).fixedSize(horizontal: false, vertical: true)
            if changes.destructiveCount > 0 {
                Label("\(changes.destructiveCount) file\(changes.destructiveCount == 1 ? "" : "s") in the vault would be replaced or deleted. Deleted files can be restored until the next cleanup.",
                      systemImage: "exclamationmark.triangle")
                    .foregroundStyle(Tint.peach.base)
                    .font(.callout)
            }
            if !changes.leftOut.isEmpty {
                Label("\(changes.leftOut.count) file\(changes.leftOut.count == 1 ? " can't be read and is" : "s can't be read and are") left out, listed below. The rest uploads as usual.",
                      systemImage: "exclamationmark.triangle")
                    .foregroundStyle(Tint.peach.base)
                    .font(.callout)
            }
            List {
                group("Left out", "exclamationmark.triangle.fill", Tint.peach.base, changes.leftOut) {
                    row($0.path, $0.reason)
                }
                group("Added", "plus.circle.fill", Tint.mint.base, changes.added) {
                    row($0.path, Fmt.bytes($0.size))
                }
                group("Replaced", "arrow.triangle.2.circlepath", Tint.peach.base, changes.overwritten) {
                    row($0.path, "\(Fmt.bytes($0.oldSize)) → \(Fmt.bytes($0.newSize))")
                }
                group("Moved or renamed", "arrow.right.circle.fill", Tint.sky.base, changes.renamed) {
                    row("\($0.from) → \($0.to)", "")
                }
                group("Deleted (restorable until Clean Up)", "minus.circle.fill", Tint.rose.base, changes.deleted) {
                    row($0.path, Fmt.bytes($0.size))
                }
                group("Folders deleted (restorable until Clean Up)", "folder.badge.minus", Tint.rose.base,
                      changes.dirsDeleted.map { IdentifiedString(value: $0) }) {
                    row($0.value, "")
                }
                group("Removed for good", "trash.fill", Tint.rose.base, changes.purged) {
                    row($0.path, Fmt.bytes($0.size))
                }
                group("Folders removed for good", "trash.fill", Tint.rose.base,
                      changes.dirsPurged.map { IdentifiedString(value: $0) }) {
                    row($0.value, "")
                }
                group("Restored", "arrow.uturn.backward.circle.fill", Tint.mint.base, changes.restored) {
                    row($0.path, Fmt.bytes($0.size))
                }
                group("Folders restored", "arrow.uturn.backward.circle.fill", Tint.mint.base,
                      changes.dirsRestored.map { IdentifiedString(value: $0) }) {
                    row($0.value, "")
                }
                group("Folders created", "folder.badge.plus", .secondary,
                      changes.dirsCreated.map { IdentifiedString(value: $0) }) {
                    row($0.value, "")
                }
                group("Finder tags and other details changed", "tag.fill", Tint.lavender.base,
                      changes.attrsChanged.map { IdentifiedString(value: $0) }) {
                    row($0.value, "")
                }
                group("Permissions or date changed (same contents)", "calendar", Tint.lavender.base,
                      changes.metaChanged) {
                    row($0.path, $0.detail)
                }
                group("Not uploaded because of the name or kind", "eye.slash", .secondary,
                      changes.skipped) {
                    row($0.path, $0.detail)
                }
                group("Notes", "info.circle", .secondary,
                      changes.notes.map { IdentifiedString(value: $0) }) {
                    Text($0.value).font(.callout).foregroundStyle(.secondary)
                }
            }
            .listStyle(.inset(alternatesRowBackgrounds: true))
        }
    }

    @ViewBuilder
    func group<T: Identifiable, Row: View>(_ title: String, _ symbol: String, _ color: Color,
                                           _ items: [T], @ViewBuilder row: @escaping (T) -> Row)
        -> some View
    {
        if !items.isEmpty {
            SwiftUI.Section {
                ForEach(items.prefix(500)) { row($0) }
                if items.count > 500 {
                    Text("… and \(items.count - 500) more").foregroundStyle(.secondary)
                }
            } header: {
                Label("\(title) (\(items.count))", systemImage: symbol).foregroundStyle(color)
            }
        }
    }

    func row(_ path: String, _ detail: String) -> some View {
        HStack {
            Text(path).lineLimit(1).truncationMode(.middle).textSelection(.enabled)
            Spacer()
            Text(detail).foregroundStyle(.secondary).monospacedDigit()
        }
    }
}

struct IdentifiedString: Identifiable {
    let value: String
    var id: String { value }
}

/// A titled page in the main window.
struct Page<Content: View>: View {
    @Environment(AppModel.self) private var model
    let title: String
    var subtitle: String?
    var symbol: String?
    var tint: Tint = .sky
    /// The page scrolls as a whole: the scroll area reaches the window's right and bottom edges
    /// and the padding is inside it, so nothing is cut off short of the edge. Pages built around
    /// a List or Table pass false: the list scrolls by itself and fills the height.
    var scrolls = true
    /// Whether the page shows the cards for a lost Google sign-in and for a full disk. The pages
    /// with their own sign-in button leave them out.
    var showsSignIn = false
    @ViewBuilder var content: Content

    /// The page for a sidebar section: its name, icon and tint.
    init(_ section: Section, scrolls: Bool = true, subtitle: String? = nil,
         @ViewBuilder content: () -> Content)
    {
        title = section.rawValue
        self.subtitle = subtitle
        symbol = section.symbol
        tint = section.tint
        showsSignIn = section != .security
        self.scrolls = scrolls
        self.content = content()
    }

    init(title: String, subtitle: String? = nil, symbol: String? = nil, tint: Tint = .sky,
         scrolls: Bool = true, showsSignIn: Bool = false, @ViewBuilder content: () -> Content)
    {
        self.title = title
        self.showsSignIn = showsSignIn
        self.subtitle = subtitle
        self.symbol = symbol
        self.tint = tint
        self.scrolls = scrolls
        self.content = content()
    }

    var body: some View {
        Group {
            if scrolls {
                ScrollView {
                    stack.padding(20).frame(maxWidth: .infinity, alignment: .leading)
                }
                // The heading scrolls away with the page and fades out under the top edge.
                .modifier(SoftTopEdge())
            } else {
                stack.padding([.top, .horizontal], 20).padding(.bottom, 14)
            }
        }
        // minHeight 0: in the main window's split view, text that grows to fit (the subtitle's
        // fixedSize) made a page demand a huge minimum height while the columns were laid out,
        // and macOS then drew both columns with no height: the sidebar lost its rows and the
        // page went blank. A page never sets the window's minimum size; content that doesn't
        // fit scrolls instead.
        .frame(minWidth: 0, maxWidth: .infinity, minHeight: 0, maxHeight: .infinity, alignment: .topLeading)
    }

    private var stack: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: subtitle == nil ? .center : .top, spacing: 12) {
                if let symbol { TintIcon(symbol: symbol, tint: tint, size: 34) }
                VStack(alignment: .leading, spacing: 3) {
                    Text(title).font(.title2.weight(.semibold))
                    if let subtitle {
                        Text(subtitle).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    }
                }
            }
            if showsSignIn {
                SignInCard()
                DiskCard(upload: model.section == .changes ? nil : { model.section = .changes })
            }
            content
        }
    }
}

/// Lays its views out in rows, wrapping to the next row when one is full (like words in text).
struct FlowLayout: Layout {
    var spacing: CGFloat = 6

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let rows = arrange(width: proposal.width ?? .infinity, subviews: subviews)
        let height = rows.map(\.height).reduce(0, +) + spacing * CGFloat(max(rows.count - 1, 0))
        let width = rows.map(\.width).max() ?? 0
        return CGSize(width: proposal.width ?? width, height: height)
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        var y = bounds.minY
        for row in arrange(width: bounds.width, subviews: subviews) {
            var x = bounds.minX
            for i in row.items {
                let size = subviews[i].sizeThatFits(.unspecified)
                subviews[i].place(at: CGPoint(x: x, y: y + (row.height - size.height) / 2),
                                  proposal: ProposedViewSize(size))
                x += size.width + spacing
            }
            y += row.height + spacing
        }
    }

    private struct Row {
        var items: [Int] = []
        var width: CGFloat = 0
        var height: CGFloat = 0
    }

    private func arrange(width: CGFloat, subviews: Subviews) -> [Row] {
        var rows: [Row] = [Row()]
        for i in subviews.indices {
            let size = subviews[i].sizeThatFits(.unspecified)
            let needed = rows[rows.count - 1].items.isEmpty ? size.width : rows[rows.count - 1].width + spacing + size.width
            if needed > width, !rows[rows.count - 1].items.isEmpty {
                rows.append(Row())
            }
            var r = rows[rows.count - 1]
            r.width = r.items.isEmpty ? size.width : r.width + spacing + size.width
            r.height = max(r.height, size.height)
            r.items.append(i)
            rows[rows.count - 1] = r
        }
        return rows.filter { !$0.items.isEmpty }
    }
}

/// Content fades out where it scrolls under the window's top edge, instead of being cut off
/// there. The fade covers the title bar strip (where the page never rests), so a page scrolled
/// to the top looks the same as without it. One mask layer: no extra drawing per frame.
struct SoftTopEdge: ViewModifier {
    func body(content: Content) -> some View {
        content.mask {
            VStack(spacing: 0) {
                LinearGradient(colors: [.black.opacity(0), .black], startPoint: .top, endPoint: .bottom)
                    .frame(height: 46)
                Rectangle()
            }
            .ignoresSafeArea()
        }
    }
}

/// Why a new passphrase can't be used yet: the rule (8+ characters, a capital, a symbol; the CLI
/// checks the same), then whether both fields match.
func passphraseProblem(_ p: String, confirm: String) -> String? {
    if let problem = PassphraseRule.problem(p) { return problem }
    if p != confirm { return "The two passphrases don't match." }
    return nil
}

/// The passphrase rule as a checklist that ticks as the user types.
struct PassphraseChecklist: View {
    let passphrase: String
    let confirm: String

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            ForEach(PassphraseRule.checks(passphrase)) { c in
                row(c.label, met: c.met)
            }
            row("Both passphrases match", met: !passphrase.isEmpty && passphrase == confirm)
        }
        .font(.caption)
    }

    func row(_ text: String, met: Bool) -> some View {
        Label(text, systemImage: met ? "checkmark.circle.fill" : "circle")
            .foregroundStyle(met ? Tint.mint.base : Color.secondary)
    }
}

/// An (i) beside a setting. What there is to know is shown while the mouse is over it, and a click
/// keeps it open until the next click.
///
/// This is AppKit, because a popover of SwiftUI takes the first click for its own end: a click on the
/// icon would close what the mouse has opened a moment before.
struct InfoButton<Content: View>: NSViewRepresentable {
    /// What VoiceOver says.
    let label: String
    @ViewBuilder let content: Content

    func makeCoordinator() -> NSHostingController<Content> {
        let c = NSHostingController(rootView: content)
        c.sizingOptions = .preferredContentSize
        return c
    }

    func makeNSView(context: Context) -> InfoIcon { InfoIcon(context.coordinator) }

    func updateNSView(_ icon: InfoIcon, context: Context) {
        icon.setAccessibilityLabel(label)
        context.coordinator.rootView = content
    }

    /// Right beside its neighbor, however much room there is.
    func sizeThatFits(_ room: ProposedViewSize, nsView icon: InfoIcon, context: Context) -> CGSize? { icon.intrinsicContentSize }

    static func dismantleNSView(_ icon: InfoIcon, coordinator: NSHostingController<Content>) { icon.close() }
}

final class InfoIcon: NSButton, NSPopoverDelegate {
    private let popover = NSPopover()
    /// Somebody has clicked, so it does not go with the mouse.
    private var isKept = false
    /// What the mouse is over: the icon, the text, or nothing while it is on its way.
    private var under: Set<ObjectIdentifier> = []
    private var timer: Timer?

    init(_ text: NSViewController) {
        super.init(frame: .zero)
        image = NSImage(systemSymbolName: "info.circle", accessibilityDescription: nil)
        imagePosition = .imageOnly
        isBordered = false
        contentTintColor = .secondaryLabelColor
        target = self
        action = #selector(clicked)
        popover.contentViewController = text
        popover.delegate = self
        // While it fades out it counts as open, and a click at that moment would do nothing.
        popover.animates = false
        for v in [self, text.view] {
            v.addTrackingArea(NSTrackingArea(rect: .zero, options: [.mouseEnteredAndExited, .activeInActiveApp, .inVisibleRect],
                                             owner: self))
        }
        NotificationCenter.default.addObserver(self, selector: #selector(close), name: NSApplication.didResignActiveNotification,
                                               object: nil)
    }

    required init?(coder: NSCoder) { nil }

    override func mouseEntered(with e: NSEvent) { mouse(e, isThere: true) }
    override func mouseExited(with e: NSEvent) { mouse(e, isThere: false) }

    private func mouse(_ e: NSEvent, isThere: Bool) {
        let place = ObjectIdentifier(e.trackingArea ?? self)
        if isThere { under.insert(place) } else { under.remove(place) }
        timer?.invalidate()
        // Not for a mouse that only passes by, and not before it had time to get from the icon to the text.
        timer = .scheduledTimer(withTimeInterval: 0.3, repeats: false) { [weak self] _ in
            MainActor.assumeIsolated { self?.settle() }
        }
    }

    private func settle() {
        guard !isKept else { return }
        if under.isEmpty { popover.close() } else { open(.applicationDefined) }
    }

    @objc private func clicked() {
        // Only VoiceOver and the keyboard get here while it is kept open: macOS closes it at a click.
        if isKept { return close() }
        isKept = true
        open(.transient)
    }

    private func open(_ until: NSPopover.Behavior) {
        popover.behavior = until
        guard !popover.isShown, window != nil else { return }
        // VoiceOver and the keyboard get here too when it is scrolled away. macOS would show nothing then.
        scrollToVisible(bounds)
        popover.show(relativeTo: bounds, of: self, preferredEdge: .maxY)
    }

    @objc func close() {
        timer?.invalidate()
        popover.close()
    }

    func popoverDidClose(_ n: Notification) {
        isKept = false
        under = []
    }
}

/// Keeps the window as tall as this view, with its top edge in place. The menu bar window grows
/// with its content but doesn't always shrink back: after a job's progress, a banner or the
/// unlock form go away it keeps the old height and centers the content, leaving empty space.
struct FitWindowHeight: ViewModifier {
    @State private var height: CGFloat = 0

    func body(content: Content) -> some View {
        content
            .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { height = $0 }
            .background(Resizer(height: height))
    }

    private struct Resizer: NSViewRepresentable {
        let height: CGFloat
        func makeNSView(context: Context) -> NSView { NSView() }
        func updateNSView(_ v: NSView, context: Context) {
            let h = height
            DispatchQueue.main.async {
                guard h > 0, let w = v.window else { return }
                let c = w.contentRect(forFrameRect: w.frame)
                guard abs(c.height - h) > 0.5 else { return }
                let r = NSRect(x: c.minX, y: c.maxY - h, width: c.width, height: h)
                w.setFrame(w.frameRect(forContentRect: r), display: true)
            }
        }
    }
}

extension View {
    func fitWindowHeight() -> some View { modifier(FitWindowHeight()) }
}
