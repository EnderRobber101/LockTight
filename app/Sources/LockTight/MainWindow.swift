import AppKit
import LockTightKit
import SwiftUI

struct MainWindow: View {
    @Environment(AppModel.self) private var model
    @State private var removingVault = false

    var body: some View {
        Group {
            switch model.phase {
            case .unlocked where model.resumedSetup != nil:
                SetupView(resuming: model.resumedSetup!)
            case .unlocked:
                unlocked
            case .setup:
                SetupView()
            case .locked where model.forgotten != nil:
                SetupView(forgotten: model.forgotten!)
            case .locked where model.addingVault:
                SetupView()
            case .locked where model.resumedSetup != nil:
                SetupView(resuming: model.resumedSetup!)
            case .noCLI:
                Page(title: "LockTight is damaged",
                     subtitle: "The locktight tool is missing from the app bundle. Rebuild the app with scripts/build-app.sh.") {}
            case .starting:
                ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
            case .locked, .unlocking, .locking:
                lockedPage
            }
        }
        // While unlocked the banner sits in the page column (see `unlocked`), so it never
        // covers the sidebar's Lock button.
        .safeAreaInset(edge: .bottom) {
            if model.phase != .unlocked || model.resumedSetup != nil { banner }
        }
        .frame(minWidth: 780, minHeight: 540)
        .sheet(item: Bindable(model).removal) { RemovalQuestionSheet(removal: $0) }
        .tint(Color.ltAccent)
    }

    @ViewBuilder
    var banner: some View {
        if let b = model.banner {
            BannerView(banner: b) { model.banner = nil }
                .padding(10)
        }
    }

    var lockedPage: some View {
        VStack(spacing: 18) {
            if model.phase == .locking {
                if let p = model.lockProblem {
                    TintIcon(symbol: "lock.trianglebadge.exclamationmark", tint: .peach, size: 64)
                    Text("The vault may not be locked yet").font(.title2.weight(.semibold))
                    Text(p).frame(width: 420).multilineTextAlignment(.center)
                        .fixedSize(horizontal: false, vertical: true)
                    Button("Try Again") { Task { await model.retryLock() } }
                } else {
                    TintIcon(symbol: "lock.rotation", tint: .sky, size: 64)
                    ProgressView("Locking…")
                }
            } else if let what = model.removing {
                TintIcon(symbol: "lock.fill", tint: .sky, size: 64)
                ProgressView(what)
            } else {
                TintIcon(symbol: "lock.fill", tint: .sky, size: 64)
                Text("LockTight is locked").font(.title2.weight(.semibold))
                MisplacedCard().frame(width: 420)
                SignInCard().frame(width: 420)
                if model.fileListLost != nil { FileListLostCard().frame(width: 420) }
                if model.storageGone != nil || model.vaultGone != nil { FilesGoneCard().frame(width: 420) }
                UnlockForm().frame(width: 320)
                VStack(spacing: 8) {
                    Button("Forgot Your Passphrase?") {
                        model.banner = nil
                        model.forgotten = model.vault
                    }
                    Button("Create or Recover Another Vault…") {
                        model.banner = nil
                        model.addingVault = true
                    }
                    if model.googleSignedOut, model.vault?.backend == "drive" {
                        Button("Google Account Gone for Good?") {
                            model.banner = nil
                            removingVault = true
                        }
                    }
                }
                .buttonStyle(.link)
                .disabled(model.phase != .locked)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .sheet(isPresented: $removingVault) {
            if let v = model.vault { RemoveVaultSheet(vault: v, shown: $removingVault) }
        }
    }

    var unlocked: some View {
        @Bindable var model = model
        return NavigationSplitView {
            List(selection: Binding(
                get: { model.section },
                set: { if let s = $0 { model.section = s } }
            )) {
                ForEach(SidebarGroup.allCases) { g in
                    SwiftUI.Section(g.rawValue) {
                        ForEach(g.sections) { s in
                            Label {
                                Text(s.rawValue)
                            } icon: {
                                TintIcon(symbol: s.symbol, tint: s.tint, size: 20)
                            }
                            .badge(badge(s))
                            .tag(s)
                        }
                    }
                }
            }
            .navigationSplitViewColumnWidth(min: 190, ideal: 210)
            .safeAreaInset(edge: .bottom) {
                LockButton { Label($0, systemImage: "lock.fill").frame(maxWidth: .infinity) }
                .controlSize(.large)
                .padding(10)
            }
        } detail: {
            // The banner floats over the bottom of the page column. Anything that takes room
            // there (a safe-area inset, a stack) made the split view taller than the window and
            // squashed the sidebar's Lock button. Information banners close by themselves.
            Group {
                switch model.section {
                case .overview: OverviewView()
                case .changes: ChangesView()
                case .upload: UploadView()
                case .offline: OfflineView()
                case .sharing: SharingView()
                case .speed: InternetSpeedView()
                case .deleted: DeletedView()
                case .check: CheckView()
                case .cleanup: CleanupView()
                case .backups: BackupsPage()
                case .security: SecurityView()
                case .inspect: InspectView()
                }
            }
            // While a banner shows, every scrolling page gets room at the bottom, so its last
            // button can scroll out from under the banner. A margin changes no frame, so it
            // doesn't resize the split view the way a safe-area inset did.
            .contentMargins(.bottom, model.banner == nil ? 0 : 56, for: .scrollContent)
            .overlay(alignment: .bottom) { banner }
            .modifier(PlainTitleBar())
        }
    }

    func badge(_ s: Section) -> Int {
        switch s {
        case .changes: return model.status?.stagedItems ?? 0
        case .sharing: return model.status?.sharing?.waiting ?? 0
        default: return 0
        }
    }
}

/// No band and no "LockTight" title over the page column. macOS drew the band starting 2 pt
/// left of the sidebar's edge, so a sliver of sidebar showed under its bottom line; without the
/// band, pages scroll under the title bar, so the title goes too (each page has its own heading,
/// and the Window menu still says LockTight).
struct PlainTitleBar: ViewModifier {
    func body(content: Content) -> some View {
        if #available(macOS 15, *) {
            content
                .toolbarBackgroundVisibility(.hidden, for: .windowToolbar)
                .toolbar(removing: .title)
        } else {
            content
        }
    }
}

struct OverviewView: View {
    @Environment(AppModel.self) private var model
    @State private var syncing = false

    var body: some View {
        Page(.overview) {
            Group {
                VStack(alignment: .leading, spacing: 14) {
                    MisplacedCard()
                    statusCard
                    LoginCard()
                    NotificationsCard()
                    WriteStateBanners()
                    if let j = model.job {
                        Card { JobProgressView(job: j) }
                    }
                    if let st = model.status, st.stagedItems > 0 {
                        Card("Not uploaded yet", symbol: Section.changes.symbol, tint: .lavender) {
                            HStack {
                                VStack(alignment: .leading, spacing: 4) {
                                    Text("\(st.stagedItems) change\(st.stagedItems == 1 ? "" : "s") made in Finder (\(Fmt.bytes(st.stagedBytes))) are on this Mac only, not encrypted, until you upload them.")
                                        .fixedSize(horizontal: false, vertical: true)
                                    Text(model.autoUploadLine)
                                        .font(.caption)
                                        .foregroundStyle(model.autoUploadWaiting == nil ? .secondary : Tint.peach.base)
                                        .fixedSize(horizontal: false, vertical: true)
                                }
                                Spacer()
                                Button("Review…") { model.section = .changes }
                            }
                        }
                    }
                    StorageBox()
                    cacheCard
                }
                .task { await model.checkNotifications() }
            }
        }
    }

    @ViewBuilder
    var statusCard: some View {
        if let v = model.vault {
            Card("Unlocked", symbol: "lock.open.fill", tint: .mint) {
                Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 7) {
                    if let n = v.name { InfoRow(label: "Vault") { Text(n).textSelection(.enabled) } }
                    InfoRow(label: "Stored on") { Text(v.backendLabel) }
                    if let mp = model.mountpoint {
                        InfoRow(label: "In Finder") { Text(mp).textSelection(.enabled) }
                    }
                    if let st = model.status {
                        InfoRow(label: "Version") { Text("\(st.vaultVersion)") }
                        InfoRow(label: "Internet speed") {
                            Button(st.internetMode.title) { model.section = .speed }
                                .buttonStyle(.link)
                                .help(st.internetMode.summary)
                        }
                        if let s = st.sharing, s.on {
                            InfoRow(label: "Local sharing") {
                                Button(s.text) { model.section = .sharing }.buttonStyle(.link)
                            }
                        }
                    }
                    if model.autoLockDeadline != nil {
                        InfoRow(label: "Automatic lock") { LockLine() }
                    }
                    InfoRow(label: "Vault ID") {
                        Text(v.id).font(.caption.monospaced()).foregroundStyle(.secondary).textSelection(.enabled)
                    }
                }
                HStack {
                    if syncing { ProgressView().controlSize(.small) }
                    Spacer()
                    Button("Check for Changes from Other Macs") {
                        Task {
                            syncing = true
                            await model.checkForChanges()
                            syncing = false
                        }
                    }
                    .disabled(syncing || model.jobRunning)
                    Button("Open in Finder") { model.openInFinder() }
                        .buttonStyle(.borderedProminent)
                        .disabled(model.mountpoint == nil)
                }
            }
        }
    }

    @ViewBuilder
    var cacheCard: some View {
        if let st = model.status {
            Card("This Mac's cache", symbol: "internaldrive.fill", tint: .peach) {
                Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 8) {
                    GridRow {
                        Text("Memory").foregroundStyle(.secondary)
                        Gauge(value: Double(st.ram.bytes), in: 0...Double(max(st.ram.cap, 1))) {}
                            .tint(Tint.peach.base)
                            .frame(width: 160)
                        Text("\(Fmt.bytes(st.ram.bytes)) of \(Fmt.bytes(st.ram.cap))")
                    }
                    GridRow {
                        Text("SSD (encrypted)").foregroundStyle(.secondary)
                        Gauge(value: Double(st.ssd.bytes), in: 0...Double(max(st.ssd.cap, 1))) {}
                            .tint(Tint.peach.base)
                            .frame(width: 160)
                        Text("\(Fmt.bytes(st.ssd.bytes)) of \(Fmt.bytes(st.ssd.cap))")
                    }
                    GridRow {
                        Text("Kept offline").foregroundStyle(.secondary)
                        Text(Fmt.bytes(st.ssd.pinnedBytes))
                        Text(st.ssd.diskFree.map { "not limited by the cache; \(Fmt.bytes($0)) free on this Mac" } ?? "not limited by the cache")
                            .foregroundStyle(.secondary)
                    }
                    GridRow {
                        Text("Downloaded").foregroundStyle(.secondary)
                        Text(Fmt.bytes(st.transfer.bytesDownloaded))
                        Text("\(st.transfer.requests) requests since unlocking").foregroundStyle(.secondary)
                    }
                }
            }
        }
    }
}

/// Storage overview: room left on Google Drive, the vault's size there, wasted space, the last
/// Full Check, and a warning before Drive fills up.
struct StorageBox: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Card("Storage", symbol: "externaldrive.fill.badge.icloud", tint: .sky) {
            VStack(alignment: .leading, spacing: 10) {
                if let r = model.storage {
                    if let w = r.warning {
                        Label(w.message, systemImage: "exclamationmark.triangle.fill")
                            .foregroundStyle(w.isCritical ? Tint.rose.base : Tint.peach.base)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    if let s = r.space { SpaceBar(space: s, vaultBytes: r.vaultBytes) }
                    Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 8) {
                        GridRow {
                            Text(r.space?.service ?? "Room left").foregroundStyle(.secondary)
                            Text(spaceText(r))
                        }
                        GridRow {
                            Text("This vault").foregroundStyle(.secondary)
                            VStack(alignment: .leading, spacing: 2) {
                                Text("\(Fmt.bytes(r.vaultBytes)) stored for \(r.files) file\(r.files == 1 ? "" : "s") (\(Fmt.bytes(r.fileBytes)))")
                                Text("\(Fmt.bytes(r.blobBytes)) data, \(Fmt.bytes(r.parityBytes)) parity, \(Fmt.bytes(r.otherBytes)) catalog and settings")
                                    .font(.caption).foregroundStyle(.secondary)
                            }
                        }
                        GridRow {
                            Text("Wasted space").foregroundStyle(.secondary)
                            HStack(alignment: .firstTextBaseline) {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(Fmt.bytes(r.wastedBytes + r.deletedBytes))
                                    Text(wastedCaption(r)).font(.caption).foregroundStyle(.secondary)
                                        .fixedSize(horizontal: false, vertical: true)
                                }
                                if r.wastedBytes + r.deletedBytes > 0 {
                                    Button("Clean Up…") { model.section = .cleanup }
                                        .controlSize(.small)
                                }
                            }
                        }
                        GridRow {
                            Text("Last check").foregroundStyle(.secondary)
                            HStack {
                                lastCheckText(r.lastCheck)
                                if r.lastCheck == nil || !(r.lastCheck?.finished ?? false) {
                                    Button(r.lastCheck == nil ? "Check Now…" : "Continue…") { model.section = .check }
                                        .controlSize(.small)
                                }
                            }
                        }
                    }
                } else if model.storageLoading {
                    HStack { ProgressView().controlSize(.small); Text("Asking \(model.vault?.backendLabel ?? "the storage") how much room is left…").foregroundStyle(.secondary) }
                } else {
                    Text("Storage details appear once the vault is unlocked and online.").foregroundStyle(.secondary)
                }
            }
        } accessory: {
            HStack {
                if let t = model.storageUpdated, model.storage != nil {
                    Text("Updated \(t, style: .relative) ago").font(.caption).foregroundStyle(.secondary)
                }
                Button {
                    Task { await model.refreshStorage() }
                } label: {
                    Image(systemName: "arrow.clockwise")
                }
                .buttonStyle(.borderless)
                .help("Refresh")
                .disabled(model.storageLoading || model.jobRunning)
            }
        }
        .task {
            if model.storageUpdated.map({ -$0.timeIntervalSinceNow > 60 }) ?? true {
                await model.refreshStorage()
            }
        }
    }

    func spaceText(_ r: StorageReply) -> String {
        guard let s = r.space else {
            return r.spaceError.map { "Unknown right now (\($0))" } ?? "Unknown"
        }
        guard let free = s.free, let total = s.total else {
            return "No storage limit (\(Fmt.bytes(s.used)) used)"
        }
        var t = "\(Fmt.bytes(free)) free of \(Fmt.bytes(total))"
        if let trash = s.trash, trash > 0 { t += " (\(Fmt.bytes(trash)) in \(model.trash.name) still counts)" }
        return t
    }

    func wastedCaption(_ r: StorageReply) -> String {
        var parts: [String] = []
        if r.wastedBytes > 0 { parts.append("\(Fmt.bytes(r.wastedBytes)) in blobs no longer used by any file") }
        if r.deletedFiles > 0 {
            parts.append("\(r.deletedFiles) deleted file\(r.deletedFiles == 1 ? "" : "s") (\(Fmt.bytes(r.deletedBytes))) kept so they can be restored")
        }
        if parts.isEmpty { return "Nothing to clean up." }
        return parts.joined(separator: "; ") + "."
    }

    @ViewBuilder
    func lastCheckText(_ c: LastCheckInfo?) -> some View {
        if let c {
            let kind = c.sample != nil ? "Quick check" : "Full Check"
            if !c.finished {
                Label("\(kind) paused, \(c.date.formatted(.relative(presentation: .named)))", systemImage: "pause.circle")
            } else if c.clean {
                Label("\(kind) \(c.date.formatted(.relative(presentation: .named))): everything intact", systemImage: "checkmark.seal.fill")
                    .foregroundStyle(Tint.mint.base)
            } else {
                Label("\(kind) \(c.date.formatted(.relative(presentation: .named))): problems found", systemImage: "exclamationmark.octagon.fill")
                    .foregroundStyle(Tint.rose.base)
            }
        } else {
            Text("Never on this Mac").foregroundStyle(.secondary)
        }
    }
}

/// One bar for the account or disk: this vault, everything else, and the room left.
struct SpaceBar: View {
    let space: StorageSpace
    let vaultBytes: UInt64

    var body: some View {
        if let total = space.total, total > 0 {
            let t = Double(total)
            let vault = min(Double(vaultBytes) / t, 1)
            let other = min(max(Double(space.used) - Double(vaultBytes), 0) / t, 1 - vault)
            VStack(alignment: .leading, spacing: 4) {
                GeometryReader { g in
                    HStack(spacing: 0) {
                        Rectangle().fill(Tint.sky.base).frame(width: g.size.width * vault)
                        Rectangle().fill(Tint.lavender.base.opacity(0.55)).frame(width: g.size.width * other)
                        Rectangle().fill(Tint.slate.base.opacity(0.18))
                    }
                }
                .frame(height: 12)
                .clipShape(Capsule())
                HStack(spacing: 14) {
                    legend(Tint.sky.base, "This vault \(Fmt.bytes(vaultBytes))")
                    legend(Tint.lavender.base.opacity(0.55), "Everything else \(Fmt.bytes(UInt64(other * t)))")
                    legend(Tint.slate.base.opacity(0.18), "Free \(Fmt.bytes(space.free ?? 0))")
                }
                .font(.caption)
                .foregroundStyle(.secondary)
            }
            .accessibilityElement(children: .combine)
        }
    }

    func legend(_ c: Color, _ text: String) -> some View {
        HStack(spacing: 4) {
            RoundedRectangle(cornerRadius: 2).fill(c).frame(width: 8, height: 8)
            Text(text)
        }
    }
}
