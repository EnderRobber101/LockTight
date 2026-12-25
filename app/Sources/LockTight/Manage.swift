import AppKit
import LockTightKit
import SwiftUI

// MARK: - Recently Deleted

/// Deleted files and folders that can still be restored, until Clean Up removes them for good.
struct DeletedView: View {
    @Environment(AppModel.self) private var model
    @State private var items: [DeletedItem]
    @State private var loaded: Bool
    @State private var restoring: String?

    /// `sample` is for pictures of the page. The real list comes from the vault.
    init(sample: [DeletedItem] = []) {
        _items = State(initialValue: sample)
        _loaded = State(initialValue: !sample.isEmpty)
    }

    var body: some View {
        Page(.deleted, scrolls: false, subtitle: "Deleted files and folders can be restored until Clean Up removes them for good. Until then they still use space on Drive.") {
            if let j = model.job { Card { JobProgressView(job: j) } }
            List {
                ForEach(items) { row($0) }
            }
            .listStyle(.inset(alternatesRowBackgrounds: true))
            .overlay {
                if !loaded {
                    ProgressView()
                } else if items.isEmpty {
                    ContentUnavailableView("Nothing to restore", systemImage: "trash.slash",
                                           description: Text("Files you delete in Finder appear here once the change is uploaded."))
                }
            }
            HStack {
                Text(summary).foregroundStyle(.secondary)
                Spacer()
                Button("Refresh") { Task { await load() } }
                Button("Clean Up…") { model.section = .cleanup }
                    .disabled(items.isEmpty)
            }
        }
        .task { await load() }
        .onChange(of: model.status?.vaultVersion) { _, _ in Task { await load() } }
    }

    var summary: String {
        guard !items.isEmpty else { return "" }
        let bytes = items.reduce(0) { $0 + $1.bytes }
        return "\(items.count) item\(items.count == 1 ? "" : "s"), \(Fmt.bytes(bytes))"
    }

    func row(_ it: DeletedItem) -> some View {
        HStack(spacing: 10) {
            Image(systemName: it.folder ? "folder.fill" : "doc.fill")
                .foregroundStyle(Tint.rose.base)
                .frame(width: 18)
            VStack(alignment: .leading, spacing: 2) {
                Text(it.name).lineLimit(1).truncationMode(.middle)
                Text(detail(it)).font(.caption).foregroundStyle(.secondary)
                    .lineLimit(1).truncationMode(.middle)
                if let f = it.restoreFirst {
                    Text("The folder \(f.path) is deleted too (\(f.date.formatted(.relative(presentation: .named)))). Restore that folder first, or restore this into the top folder.")
                        .font(.caption).foregroundStyle(Tint.peach.base)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            Spacer()
            if restoring == it.id {
                ProgressView().controlSize(.small)
            } else {
                Button(it.restoreFirst == nil ? "Restore" : "Restore into Top Folder") {
                    Task { await restore(it) }
                }
                .disabled(restoring != nil || model.jobRunning)
            }
        }
        .padding(.vertical, 2)
    }

    func detail(_ it: DeletedItem) -> String {
        var parts = ["in \(it.folderPath)"]
        if it.folder { parts.append("\(it.files) file\(it.files == 1 ? "" : "s")") }
        parts.append(Fmt.bytes(it.bytes))
        parts.append("deleted \(it.date.formatted(.relative(presentation: .named)))")
        return parts.joined(separator: " · ")
    }

    func load() async {
        guard let c = model.control else { return }
        do {
            items = try await c.send(.deleted, as: DeletedReply.self, timeout: 60).items
        } catch {
            model.show(error)
        }
        loaded = true
    }

    func restore(_ it: DeletedItem) async {
        guard let c = model.control else { return }
        restoring = it.id
        defer { restoring = nil }
        let toTop = it.restoreFirst != nil
        do {
            let r = try await c.send(.restore(it, toTop: toTop), as: RestoreReply.self, timeout: 300)
            model.show(it.said(restoredAt: r.restored, toTop: toTop))
            await load()
            await model.poll()
            Task { await model.refreshStorage() }
        } catch {
            // The list may be an old one: show what there is now.
            await load()
            model.show(error)
        }
    }
}

// MARK: - Clean Up

/// Frees space: deleted files removed for good (`gc`) and blobs repacked that are mostly empty or have no parity (`defrag`),
/// previewed first.
struct CleanupView: View {
    @Environment(AppModel.self) private var model
    @State private var age = 0
    @State private var repack = true
    @State private var plan: CleanupPlanReply?
    @State private var planned: (age: Int, repack: Bool) = (0, true)
    @State private var busy = false
    @State private var confirm = false

    static let ages: [(String, Int)] = [("All deleted files", 0),
                                        ("Files deleted more than 7 days ago", 7),
                                        ("Files deleted more than 30 days ago", 30)]

    var body: some View {
        Page(.cleanup, subtitle: "Frees space on Drive: removes deleted files for good, unused and stray blobs, and repacks blobs that are mostly empty or have no parity. Only this vault's files in My Drive/LockTight are touched, and you see exactly what goes first.") {
            Group {
                VStack(alignment: .leading, spacing: 14) {
                    if let j = model.job { Card { JobProgressView(job: j) } }
                    wasteCard
                    if let plan { planCard(plan) } else { optionsCard }
                }
            }
        }
        .task {
            if model.storageUpdated.map({ -$0.timeIntervalSinceNow > 60 }) ?? true {
                await model.refreshStorage()
            }
        }
        .confirmationDialog("Remove deleted files for good?", isPresented: $confirm) {
            Button("Clean Up", role: .destructive) { if let plan { Task { await run(plan) } } }
        } message: {
            Text("\(plan?.purgeItems ?? 0) deleted item\(plan?.purgeItems == 1 ? "" : "s") can't be restored afterwards.")
        }
    }

    @ViewBuilder
    var wasteCard: some View {
        Card("Space you can free", symbol: "chart.pie.fill", tint: .butter) {
            if let r = model.storage {
                Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 6) {
                    InfoRow(label: "Unused blobs") {
                        Text(r.wastedBytes > 0 ? Fmt.bytes(r.wastedBytes) : "None")
                    }
                    InfoRow(label: "Deleted files") {
                        HStack {
                            Text(r.deletedFiles > 0
                                ? "\(r.deletedFiles) file\(r.deletedFiles == 1 ? "" : "s"), \(Fmt.bytes(r.deletedBytes))"
                                : "None")
                            if r.deletedFiles > 0 {
                                Button("View…") { model.section = .deleted }.controlSize(.small)
                            }
                        }
                    }
                }
                Text("Blobs that are only partly used, or have no parity yet, are shown in the preview if you choose to repack them.")
                    .font(.caption).foregroundStyle(.secondary)
            } else if model.storageLoading {
                HStack { ProgressView().controlSize(.small); Text("Measuring…").foregroundStyle(.secondary) }
            } else {
                Text("Unknown right now.").foregroundStyle(.secondary)
            }
        } accessory: {
            if let r = model.storage {
                Pill(text: Fmt.bytes(r.wastedBytes + r.deletedBytes), tint: .butter)
            }
        }
    }

    var optionsCard: some View {
        Card("What to clean up", symbol: "slider.horizontal.3", tint: .slate) {
            Picker("Remove for good", selection: $age) {
                ForEach(Self.ages, id: \.1) { Text($0.0).tag($0.1) }
            }
            .frame(maxWidth: 420)
            Toggle("Also repack blobs that are mostly empty or have no parity", isOn: $repack)
            Text("The files still in those blobs are uploaded again into new, full blobs, then the old ones are deleted. This takes longer and uses upload data.")
                .font(.caption).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            HStack {
                if busy { ProgressView().controlSize(.small); Text("Working out what can go…").foregroundStyle(.secondary) }
                Spacer()
                Button("Preview Clean Up…") { Task { await preview() } }
                    .buttonStyle(.borderedProminent)
                    .disabled(busy || model.jobRunning)
            }
        }
    }

    func planCard(_ p: CleanupPlanReply) -> some View {
        Card("Preview", symbol: "list.bullet.rectangle", tint: .butter) {
            if p.empty {
                Label("Nothing to clean up right now.", systemImage: "checkmark.circle.fill")
                    .foregroundStyle(Tint.mint.base)
            } else {
                if p.purgeItems > 0 {
                    Label("\(p.purgeItems) deleted item\(p.purgeItems == 1 ? "" : "s") will be removed for good and can't be restored afterwards.",
                          systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(Tint.rose.base)
                        .fixedSize(horizontal: false, vertical: true)
                    VStack(alignment: .leading, spacing: 3) {
                        ForEach(p.changes.purged.prefix(100)) { f in
                            HStack {
                                Text(f.path).lineLimit(1).truncationMode(.middle)
                                Spacer()
                                Text(Fmt.bytes(f.size)).foregroundStyle(.secondary).monospacedDigit()
                            }
                            .font(.callout)
                        }
                        if p.changes.purged.count > 100 {
                            Text("… and \(p.changes.purged.count - 100) more").foregroundStyle(.secondary)
                        }
                        ForEach(p.changes.dirsPurged.prefix(100), id: \.self) { path in
                            HStack {
                                Text(path).lineLimit(1).truncationMode(.middle)
                                Spacer()
                                Text("folder").foregroundStyle(.secondary)
                            }
                            .font(.callout)
                        }
                        if p.changes.dirsPurged.count > 100 {
                            Text("… and \(p.changes.dirsPurged.count - 100) more folders").foregroundStyle(.secondary)
                        }
                    }
                    .padding(10)
                    .background(RoundedRectangle(cornerRadius: 8).fill(Color(nsColor: .textBackgroundColor).opacity(0.6)))
                }
                let orphans = p.orphans ?? 0
                let unused = p.blobsFreed - orphans
                if unused > 0 {
                    Label("\(unused) unused blob\(unused == 1 ? "" : "s") deleted from \(model.vault?.backendLabel ?? "Drive").",
                          systemImage: "trash")
                }
                if orphans > 0 {
                    Label("\(orphans) stray blob\(orphans == 1 ? "" : "s") left by an interrupted upload deleted: nothing in the vault uses \(orphans == 1 ? "it" : "them").",
                          systemImage: "trash.slash")
                        .fixedSize(horizontal: false, vertical: true)
                }
                if let n = p.strays, n > 0 {
                    Label("\(n) other leftover\(n == 1 ? "" : "s") (\(Fmt.bytes(p.strayBytes ?? 0))) moved to \(model.trash.name): second copies under one name, uploads of an odd size, old copies of the file list.",
                          systemImage: "arrow.up.trash")
                        .fixedSize(horizontal: false, vertical: true)
                }
                if let r = p.repack, r.blobs > 0 {
                    Label("Repacks \(r.what): downloads what is in use (\(Fmt.bytes(r.bytes))), uploads it again, checks it and frees \(r.freed) blob\(r.freed == 1 ? "" : "s").",
                          systemImage: "shippingbox")
                        .fixedSize(horizontal: false, vertical: true)
                }
                if p.parityDownloadBytes > 0 {
                    Text("Parity is kept up to date: this downloads about \(Fmt.bytes(p.parityDownloadBytes)) first.")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
            Label(onlyOursText(p), systemImage: "checkmark.shield")
                .font(.caption).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            HStack {
                Spacer()
                Button(p.empty ? "Done" : "Cancel") { plan = nil }
                if !p.empty {
                    Button("Clean Up") {
                        if p.purgeItems > 0 { confirm = true } else { Task { await run(p) } }
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(model.jobRunning)
                }
            }
        }
    }

    /// What Clean Up never touches.
    func onlyOursText(_ p: CleanupPlanReply) -> String {
        var t = "Only this vault's own files in My Drive/LockTight are touched: files named with its keys that nothing in it uses."
        if let n = p.foreign, n > 0 {
            t += n == 1
                ? " The 1 other file in that folder (another vault's, a backup's or your own) stays as it is."
                : " The \(n) other files in that folder (another vault's, a backup's or your own) stay as they are."
        }
        return t
    }

    func preview() async {
        guard let c = model.control else { return }
        busy = true
        defer { busy = false }
        planned = (age, repack)
        do {
            plan = try await c.send(.cleanupPlan(olderThanDays: age == 0 ? nil : UInt64(age), repack: repack),
                                    as: CleanupPlanReply.self, timeout: 600)
        } catch {
            model.show(error)
        }
    }

    func run(_ p: CleanupPlanReply) async {
        guard let c = model.control else { return }
        do {
            try await c.send(.cleanup(token: p.token, olderThanDays: planned.age == 0 ? nil : UInt64(planned.age),
                                      repack: planned.repack))
            plan = nil
            await model.poll()
        } catch {
            // Something changed since the preview: show what there is now.
            model.show(error)
            plan = nil
            await preview()
        }
    }
}

// MARK: - What Google Sees

/// Every file in the LockTight folder as Google sees it: a random name and a size. What each one
/// is, and what it is responsible for, gets worked out here with the vault's keys.
struct InspectView: View {
    @Environment(AppModel.self) private var model
    @State private var reply: InspectReply?
    @State private var loading = false
    @State private var selection: Int?

    /// `sample`: data to show without asking the mount (snapshots).
    init(sample: InspectReply? = nil, select: Int? = nil) {
        _reply = State(initialValue: sample)
        _selection = State(initialValue: select)
    }

    /// Rows with their own ids: Drive allows two files with one name.
    struct Row: Identifiable {
        let id: Int
        let item: InspectItem
    }

    /// How each kind is shown: a name, an icon and a tint.
    static func look(_ kind: String) -> (title: String, symbol: String, tint: Tint) {
        switch kind {
        case "blob": return ("Data blob", "shippingbox.fill", .sky)
        case "tail": return ("Newest small files", "tray.full.fill", .mint)
        case "parity": return ("Parity", "square.stack.3d.up.fill", .butter)
        case "catalog": return ("File list", "list.bullet.rectangle.fill", .lavender)
        case "lease": return ("Write lock", "lock.fill", .slate)
        case "recovery": return ("Recovery seal", "key.fill", .peach)
        case "config": return ("Settings", "gearshape.fill", .slate)
        case "orphan": return ("Left over", "exclamationmark.triangle.fill", .rose)
        case "stray": return ("Stray copy", "exclamationmark.triangle.fill", .rose)
        case "queued": return ("Being removed", "trash.fill", .slate)
        default: return ("Not this vault's", "circle.dashed", .slate)
        }
    }

    /// "1 file list", "2 file lists".
    static func counted(_ n: Int, _ kind: String) -> String {
        let one = look(kind).title.lowercased()
        let many = ["blob", "catalog", "lease", "recovery"].contains(kind) ? one + "s" : kind == "stray" ? "stray copies" : one
        return "\(n) \(n == 1 ? one : many)"
    }

    static let kindOrder = ["blob", "tail", "parity", "catalog", "recovery", "lease", "config", "queued",
                            "orphan", "stray", "other"]

    var body: some View {
        Page(.inspect, scrolls: false, subtitle: "Exactly what Google can see in My Drive/LockTight: random names, sizes and encrypted bytes. What each file is, and what it's responsible for, is worked out on this Mac with your keys; Google can't tell any of it.") {
            if let r = reply {
                let rows = r.items.enumerated().map { Row(id: $0.offset, item: $0.element) }
                summary(r)
                Table(rows, selection: $selection) {
                    TableColumn("Name Google sees") { row in
                        Text(row.item.name).font(.caption.monospaced())
                            .foregroundStyle(row.item.isOurs ? .primary : .secondary)
                            .truncationMode(.middle)
                    }
                    .width(min: 150, ideal: 230, max: 250)
                    TableColumn("Size") { row in
                        Text(Fmt.bytes(row.item.size)).monospacedDigit()
                    }
                    .width(76)
                    TableColumn("What it is") { row in
                        let look = Self.look(row.item.kindKey)
                        HStack(spacing: 6) {
                            Image(systemName: look.symbol).foregroundStyle(look.tint.base)
                                .frame(width: 16)
                            Text(look.title)
                            Text(row.item.brief).foregroundStyle(.secondary).lineLimit(1)
                        }
                        .opacity(row.item.isOurs ? 1 : 0.6)
                    }
                }
                .frame(minHeight: 150)
                detail(rows)
            } else if loading {
                ProgressView("Listing the LockTight folder…")
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                Button("Show What Google Sees") { Task { await load() } }
            }
        }
        .task { if reply == nil { await load() } }
    }

    func summary(_ r: InspectReply) -> some View {
        let counts = Dictionary(grouping: r.items, by: \.kindKey).mapValues(\.count)
        return HStack(alignment: .top, spacing: 8) {
            FlowLayout(spacing: 6) {
                Pill(text: "\(r.items.count) files · \(Fmt.bytes(r.items.reduce(0) { $0 + $1.size }))", tint: .peach)
                Pill(text: "0 readable names", tint: .mint)
                ForEach(Self.kindOrder.filter { counts[$0] != nil }, id: \.self) { k in
                    let look = Self.look(k)
                    Pill(text: Self.counted(counts[k]!, k), tint: look.tint)
                        .help(Self.kindHelp(k))
                }
            }
            Button("Refresh") { Task { await load() } }.disabled(loading).fixedSize()
        }
    }

    static func kindHelp(_ k: String) -> String {
        switch k {
        case "blob": return "Blobs hold your files' encrypted, compressed pieces, packed together."
        case "tail": return "The blob that takes your newest small files until it's full."
        case "parity": return "Parity files can rebuild damaged or missing blobs."
        case "catalog": return "The encrypted, signed file list: names, sizes, checksums and where each file's pieces are."
        case "recovery": return "The vault's keys, sealed to your recovery kit."
        case "lease": return "The write lock that keeps two Macs from changing the vault at once."
        case "orphan", "stray": return "Leftovers nothing uses. Clean Up removes them."
        case "queued": return "No longer used; removed with the next upload."
        default: return "Files this vault's keys can't read: another vault's, a backup's or your own. LockTight never changes them from here."
        }
    }

    @ViewBuilder
    func detail(_ rows: [Row]) -> some View {
        if let sel = selection, sel < rows.count {
            let item = rows[sel].item
            let look = Self.look(item.kindKey)
            Card(look.title, symbol: look.symbol, tint: look.tint) {
                Text(item.role ?? item.label)
                    .fixedSize(horizontal: false, vertical: true)
                    .textSelection(.enabled)
                if let files = item.files, !files.isEmpty {
                    let n = item.fileCount ?? files.count
                    Text(n > files.count ? "Holds data of \(n) files (first \(files.count) shown):" : "Holds data of:")
                        .font(.callout.weight(.medium))
                    pathList(files)
                }
                if let p = item.protects, !p.isEmpty {
                    Text(item.kindKey == "parity" ? "Protects these \(p.count) blob\(p.count == 1 ? "" : "s"):" : "Protected by:")
                        .font(.callout.weight(.medium))
                    HStack(spacing: 8) {
                        ForEach(Array(p.prefix(6)), id: \.self) { name in
                            Button(String(name.prefix(8)) + "…") {
                                selection = rows.first { $0.item.name == name }?.id
                            }
                            .buttonStyle(.link)
                            .font(.callout.monospaced())
                            .help(name)
                        }
                        if p.count > 6 { Text("and \(p.count - 6) more").foregroundStyle(.secondary) }
                    }
                }
            } accessory: {
                Text(Fmt.bytes(item.size)).foregroundStyle(.secondary).monospacedDigit()
            }
            .fixedSize(horizontal: false, vertical: true)
        } else {
            Label("Select a file to see what it's responsible for.", systemImage: "hand.point.up.left")
                .foregroundStyle(.secondary)
                .font(.callout)
        }
    }

    func pathList(_ files: [String]) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 2) {
                ForEach(files, id: \.self) { f in
                    Text(f).font(.callout).lineLimit(1).truncationMode(.middle)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
            .padding(8)
        }
        .frame(height: min(CGFloat(files.count) * 19 + 16, 100))
        .background(RoundedRectangle(cornerRadius: 8).fill(Color(nsColor: .textBackgroundColor).opacity(0.6)))
    }

    func load() async {
        guard let c = model.control else { return }
        loading = true
        defer { loading = false }
        do {
            reply = try await c.send(.inspect, as: InspectReply.self, timeout: 120)
        } catch {
            model.show(error)
        }
    }
}

// MARK: - Backups

struct BackupsPage: View {
    var body: some View {
        BackupsWindow(embedded: true)
    }
}

// MARK: - Account & Security

struct SecurityView: View {
    @Environment(AppModel.self) private var model
    @State private var drive: DriveStatus?
    @State private var vaultName = ""
    @State private var renaming = false
    @State private var changing = false
    @State private var current = ""
    @State private var newPass = ""
    @State private var confirmPass = ""
    @State private var working = false
    @State private var parity: ParityReply?
    @State private var paritySetting = "40+2"
    @State private var deleting = false

    static let parityChoices: [(String, String)] = [
        ("Off", "off"),
        ("40+1: 1 damaged blob per 40 (2.5% extra)", "40+1"),
        ("40+2: 2 damaged blobs per 40 (5% extra, recommended)", "40+2"),
        ("20+2: 2 damaged blobs per 20 (10% extra)", "20+2"),
    ]

    var isDrive: Bool { model.vault?.backend == "drive" }

    var body: some View {
        Page(.security, subtitle: "Who can open this vault, and how it protects itself.") {
            Group {
                VStack(alignment: .leading, spacing: 14) {
                    nameCard
                    accountCard
                    WriterCard()
                    passphraseCard
                    touchIDCard
                    parityCard
                    recoveryCard
                    deleteCard
                }
            }
        }
        .task {
            vaultName = model.vault?.name ?? ""
            if isDrive { drive = await model.driveStatus() }
            await loadParity()
        }
        .onChange(of: model.signInTask == nil) { _, ended in
            if ended && isDrive { Task { drive = await model.driveStatus() } }
        }
        .sheet(isPresented: $deleting) {
            if let v = model.vault { DeleteVaultSheet(vault: v, shown: $deleting) }
        }
    }

    var nameCard: some View {
        Card("Vault name", symbol: "tag.fill", tint: .slate) {
            HStack(alignment: .top) {
                VaultNameField(name: $vaultName).frame(maxWidth: 420)
                Spacer()
                Button("Save") {
                    Task {
                        renaming = true
                        await model.renameVault(newName)
                        vaultName = model.vault?.name ?? ""
                        renaming = false
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(renaming || model.jobRunning || model.status?.readOnly == true
                    || newName.count > VaultEntry.maxName || newName == model.vault?.name ?? "")
            }
        }
    }

    private var newName: String { vaultName.trimmingCharacters(in: .whitespacesAndNewlines) }

    var accountCard: some View {
        Card(isDrive ? "Google account" : "Storage", symbol: isDrive ? "person.crop.circle.fill" : "folder.fill",
             tint: .sky) {
            if isDrive {
                if let d = drive {
                    if d.signedIn && !model.googleSignedOut {
                        Label("Signed in. LockTight can see only the files it created.", systemImage: "checkmark.circle.fill")
                            .foregroundStyle(Tint.mint.base)
                    } else if let why = d.kept {
                        Label(why + ".", systemImage: "key.slash.fill")
                            .foregroundStyle(Tint.peach.base).fixedSize(horizontal: false, vertical: true)
                    } else {
                        Label("Signed out. Uploads wait until you sign in again. Nothing is lost.", systemImage: "exclamationmark.circle.fill")
                            .foregroundStyle(Tint.rose.base)
                    }
                } else {
                    HStack { ProgressView().controlSize(.small); Text("Checking…").foregroundStyle(.secondary) }
                }
                Text("If your Google Cloud project is in Testing, Google signs LockTight out every 7 days. Sign in again here when that happens. Personal mode projects do not have this limit.")
                    .font(.caption).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                HStack {
                    if let signIn = model.signInTask {
                        ProgressView().controlSize(.small)
                        Text("Finish signing in in your browser…").foregroundStyle(.secondary)
                        Spacer()
                        Button("Cancel") { signIn.cancel() }
                    } else if model.googleSignedOut || drive?.signedIn == false {
                        Spacer()
                        if drive?.kept != nil {
                            Button("Try Again") { Task { drive = nil; drive = await model.driveStatus() } }
                        }
                        Button("Sign In with Google") { model.signInWithGoogle() }
                            .buttonStyle(.borderedProminent)
                    } else {
                        Spacer()
                        Button("Sign In Again…") { model.signInWithGoogle() }
                    }
                }
            } else {
                Text(model.vault?.backendLabel ?? "").textSelection(.enabled)
            }
        }
    }

    var passphraseCard: some View {
        Card("Passphrase", symbol: "lock.fill", tint: .lavender) {
            Text("Unlocks the vault on this Mac. Changing it doesn't change your recovery kit or the passphrase on other Macs.")
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            if changing {
                VStack(alignment: .leading, spacing: 8) {
                    SecureField("Current passphrase", text: $current)
                    SecureField("New passphrase", text: $newPass)
                    SecureField("New passphrase again", text: $confirmPass)
                    PassphraseChecklist(passphrase: newPass, confirm: confirmPass)
                }
                .frame(maxWidth: 360)
                HStack {
                    Spacer()
                    Button("Cancel") { resetPassphrase() }
                    Button("Change Passphrase") { Task { await changePassphrase() } }
                        .buttonStyle(.borderedProminent)
                        .disabled(working || current.isEmpty || passphraseProblem(newPass, confirm: confirmPass) != nil)
                }
            } else {
                HStack {
                    Spacer()
                    Button("Change Passphrase…") { changing = true }
                }
            }
        }
    }

    var touchIDCard: some View {
        Card("Touch ID", symbol: "touchid", tint: .mint) {
            Text(model.touchIDUnavailable ?? "Unlock with your fingerprint instead of typing the passphrase. Your passphrase always works too.")
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            HStack {
                Spacer()
                if model.touchIDUnavailable != nil && !model.touchIDEnabled {
                    // Turning it on in LockTight would fail: send them to the Mac's own setting.
                    Button("Open Touch ID & Password…") {
                        if let url = URL(string: "x-apple.systempreferences:com.apple.Touch-ID-Settings.extension") {
                            NSWorkspace.shared.open(url)
                        }
                    }
                } else {
                    SettingsLink { Text(model.touchIDEnabled ? "Touch ID Settings…" : "Turn On in Settings…") }
                }
            }
        } accessory: {
            Pill(text: model.touchIDEnabled ? "On" : "Off", tint: model.touchIDEnabled ? .mint : .slate)
        }
    }

    var parityCard: some View {
        Card("Parity", symbol: "square.stack.3d.up.fill", tint: .butter) {
            Text("Extra blobs that can rebuild damaged or missing ones. Check & Repair uses them.")
                .foregroundStyle(.secondary)
            if let p = parity {
                Text(p.m == 0
                    ? "Off. Blobs uploaded from now on have no parity."
                    : "\(p.protectedBlobs) blob\(p.protectedBlobs == 1 ? "" : "s") protected in \(p.stripes) group\(p.stripes == 1 ? "" : "s")\(p.unprotectedSealed > 0 ? "; \(p.unprotectedSealed) not protected yet. Clean Up with repacking protects \(p.unprotectedSealed == 1 ? "it" : "them")" : "").")
                Picker("Protection", selection: $paritySetting) {
                    ForEach(Self.parityChoices, id: \.1) { Text($0.0).tag($0.1) }
                    if !Self.parityChoices.contains(where: { $0.1 == p.setting }) {
                        Text(p.setting).tag(p.setting)
                    }
                }
                .frame(maxWidth: 460)
                if paritySetting != p.setting {
                    HStack {
                        Text("Applies to blobs uploaded from now on; existing groups keep theirs.")
                            .font(.caption).foregroundStyle(.secondary)
                        Spacer()
                        Button("Revert") { paritySetting = p.setting }
                        Button("Apply") { Task { await applyParity() } }
                            .buttonStyle(.borderedProminent)
                            .disabled(working || model.jobRunning)
                    }
                }
            } else {
                ProgressView().controlSize(.small)
            }
        } accessory: {
            if let p = parity { Pill(text: p.setting, tint: .butter) }
        }
    }

    var recoveryCard: some View {
        Card("Recovery kit", symbol: "doc.text.fill", tint: .peach) {
            Text("Your 24 recovery words are the only way to open this vault on a new Mac, or if you forget your passphrase. LockTight never stores them, so they can't be shown again. Keep the kit you printed or saved somewhere safe, away from this Mac.")
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    var deleteCard: some View {
        Card("Delete this vault", symbol: "trash.fill", tint: .rose) {
            Text("Moves every file of this vault to the trash and removes it from this Mac. Other Macs lose access too. \(model.trash.about)")
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            HStack {
                Spacer()
                Button("Delete Vault…", role: .destructive) { deleting = true }
                    .disabled(model.jobRunning)
            }
        }
    }

    func resetPassphrase() {
        changing = false
        current = ""
        newPass = ""
        confirmPass = ""
    }

    func changePassphrase() async {
        guard let c = model.control else { return }
        working = true
        defer { working = false }
        do {
            try await c.send(.passwd(current: current, new: newPass), timeout: 120)
            resetPassphrase()
            model.show("Passphrase changed. Use the new one to unlock on this Mac.")
        } catch {
            current = ""
            model.show(error)
        }
    }

    func loadParity() async {
        guard let c = model.control else { return }
        do {
            let p = try await c.send(.parity(), as: ParityReply.self, timeout: 60)
            parity = p
            paritySetting = p.setting
        } catch {
            model.show(error)
        }
    }

    func applyParity() async {
        guard let c = model.control else { return }
        working = true
        defer { working = false }
        do {
            let p = try await c.send(.parity(set: paritySetting), as: ParityReply.self, timeout: 120)
            parity = p
            paritySetting = p.setting
            model.show(p.m == 0 ? "Parity is off for blobs uploaded from now on." : "Parity is now \(p.setting) for blobs uploaded from now on.")
        } catch {
            model.show(error)
        }
    }
}

/// Deleting a vault: type its short ID and the passphrase.
struct DeleteVaultSheet: View {
    @Environment(AppModel.self) private var model
    let vault: VaultEntry
    @Binding var shown: Bool
    @State private var typed = ""
    @State private var passphrase = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                TintIcon(symbol: "trash.fill", tint: .rose, size: 30)
                Text("Delete this vault?").font(.title3.weight(.semibold))
            }
            Text(vault.backend == "drive"
                ? "Every file of \(vault.titleWithId) moves to your Google Drive trash. Google keeps trashed files for 30 days, then deletes them for good. This Mac forgets the vault, and other Macs can no longer open it."
                : "Every file of \(vault.titleWithId) moves to the trash, and this Mac forgets the vault. \(TrashPlace(of: vault.backend).about)")
                .fixedSize(horizontal: false, vertical: true)
            Text("Finder changes that you did not upload are not part of that. If there are any, LockTight shows them first and deletes nothing yet.")
                .fixedSize(horizontal: false, vertical: true)
            Text("LockTight locks first. Type **\(vault.shortId)** and your passphrase to confirm.")
                .fixedSize(horizontal: false, vertical: true)
            TextField(vault.shortId, text: $typed)
                .font(.body.monospaced())
            SecureField("Your passphrase", text: $passphrase)
            HStack {
                Spacer()
                Button("Cancel") { shown = false }
                    .keyboardShortcut(.cancelAction)
                Button("Delete Vault", role: .destructive) {
                    let p = passphrase
                    shown = false
                    Task { await model.deleteVault(vault, passphrase: p) }
                }
                .disabled(typed.trimmingCharacters(in: .whitespaces) != vault.shortId || passphrase.isEmpty)
            }
        }
        .padding(22)
        .frame(width: 460)
    }
}

/// Delete Vault found Finder changes that are nowhere else. Nothing is deleted yet.
struct UnsentChangesSheet: View {
    @Environment(AppModel.self) private var model
    let question: AppModel.DeleteQuestion

    private var unsent: UnsentReply { question.unsent }
    private var hasFiles: Bool { unsent.items.contains { ["new", "edited", "unnamed", "new_folder", "new_link"].contains($0.what) } }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                TintIcon(symbol: "exclamationmark.triangle.fill", tint: .peach, size: 30)
                Text("Some changes are only on this Mac").font(.title3.weight(.semibold))
            }
            Text("Nothing was deleted yet. These Finder changes were never uploaded to \(question.vault.titleWithId). Deleting the vault removes them for good. They do not go to the trash.")
                .fixedSize(horizontal: false, vertical: true)
            if !unsent.items.isEmpty {
                ScrollView {
                    VStack(alignment: .leading, spacing: 4) {
                        ForEach(Array(unsent.items.prefix(200).enumerated()), id: \.offset) { _, i in
                            Text(i.text).font(.callout).fixedSize(horizontal: false, vertical: true)
                        }
                        if unsent.items.count > 200 {
                            Text("and \(unsent.items.count - 200) more").foregroundStyle(.secondary)
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                .frame(maxHeight: 220)
            }
            if unsent.unfinishedUpload {
                Text("An upload also stopped before it was finished. To keep it, cancel, unlock the vault and choose Resume Upload.")
                    .fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                Button("Cancel") { model.deleteQuestion = nil }
                    .keyboardShortcut(.cancelAction)
                Spacer()
                Button("Discard and Delete Vault", role: .destructive) { go(.discard) }
                if hasFiles {
                    Button("Save to a Folder, Then Delete…") { save() }
                }
            }
        }
        .padding(22)
        .frame(width: 540)
    }

    private func save() {
        let p = NSSavePanel()
        p.message = "LockTight makes this folder and copies the files into it. It deletes the vault only after every copy was checked."
        p.nameFieldStringValue = "Unsent changes from \(question.vault.shortId)"
        p.prompt = "Save and Delete Vault"
        if p.runModal() == .OK, let url = p.url { go(.save(url)) }
    }

    private func go(_ choice: AppModel.UnsentChoice) {
        let q = question
        model.deleteQuestion = nil
        Task { await model.deleteVault(q.vault, passphrase: q.passphrase, unsent: choice) }
    }
}
