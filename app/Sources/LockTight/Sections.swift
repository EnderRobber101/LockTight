import AppKit
import LockTightKit
import SwiftUI
import UniformTypeIdentifiers

// MARK: - Finder changes

/// Changes made in Finder are staged on this Mac; this page previews them (the Pre-Flight
/// Diff) and uploads exactly what was previewed.
/// When Finder changes upload by themselves, and a Schedule… button for the settings.
struct AutoUploadStrip: View {
    @Environment(AppModel.self) private var model
    @State private var editing = false

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: !model.settings.autoUploadEnabled ? "clock.badge.xmark"
                  : model.autoUploadsPaused ? "pause.circle" : "clock.arrow.circlepath")
                .foregroundStyle(model.autoUploadWaiting == nil ? Tint.lavender.base : Tint.peach.base)
            Text(model.autoUploadLine)
                .foregroundStyle(model.autoUploadWaiting == nil ? .primary : Tint.peach.base)
                .fixedSize(horizontal: false, vertical: true)
            Spacer()
            if model.settings.autoUploadEnabled { AutoUploadPauseButton(compact: true) }
            Button(model.settings.autoUploadEnabled ? "Schedule…" : "Turn On…") { editing = true }
                .popover(isPresented: $editing, arrowEdge: .bottom) {
                    Form { AutoUploadSettings() }
                        .formStyle(.grouped)
                        .frame(width: 460)
                        .fixedSize(horizontal: false, vertical: true)
                }
        }
        .font(.callout)
        .padding(.horizontal, 12).padding(.vertical, 8)
        .background(RoundedRectangle(cornerRadius: 10, style: .continuous).fill(Tint.lavender.soft))
    }
}

struct ChangesView: View {
    @Environment(AppModel.self) private var model
    @State private var plan: PlanReply?
    @State private var loading = false
    @State private var confirmUpload = false
    @State private var confirmDiscard = false
    @State private var discardEdit: LeftOut?

    init() {}

    /// For `--snapshot`: with sample changes.
    init(preview: PlanReply) { _plan = State(initialValue: preview) }

    var body: some View {
        Page(.changes, scrolls: false,
             subtitle: "What you changed in ~/LockTight stays on this Mac until you upload it here.") {
            AutoUploadStrip()
            WriteStateBanners()
            if let j = model.job {
                Card { JobProgressView(job: j) }
            }
            if let notes = model.status?.notes, !notes.isEmpty {
                NotesCard(notes: notes) { Task { await settle(.clearNotes) } }
            }
            if let cut = plan?.changes.incomplete, !cut.isEmpty {
                IncompleteEditsCard(edits: cut, keep: { p in Task { await settle(.keepIncomplete(p)) } },
                                    discard: { discardEdit = $0 })
            }
            if let plan, !plan.empty {
                DiffView(changes: plan.changes, summary: plan.summary)
                HStack {
                    Button("Discard All…", role: .destructive) { confirmDiscard = true }
                    Spacer()
                    Button("Refresh") { Task { await load() } }
                    Button("Upload These Changes") {
                        if plan.changes.destructiveCount > 0 { confirmUpload = true } else { commit(plan) }
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(model.jobRunning || model.status?.takesNoFiles == true)
                }
            } else if loading {
                ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if model.job?.kind == "commit" {
                Text("Changes you make in Finder now go into the next upload.")
                    .font(.callout).foregroundStyle(.secondary)
                Spacer(minLength: 0)
            } else {
                // Centered in the space left, with Refresh at the bottom right like the other pages.
                ContentUnavailableView("No changes to upload", systemImage: "checkmark.circle",
                                       description: Text("Files you add, edit, move or delete in Finder show up here."))
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                HStack {
                    Spacer()
                    Button("Refresh") { Task { await load() } }
                }
            }
        }
        .task { await load() }
        .onChange(of: model.status?.stagedItems) { _, _ in
            if !model.jobRunning { Task { await load() } }
        }
        // A stopped or failed upload leaves the changes here, with the same count as before.
        .onChange(of: model.jobRunning) { _, running in
            if !running { Task { await load() } }
        }
        .confirmationDialog("Replace or delete files in the vault?", isPresented: $confirmUpload) {
            Button("Upload") { if let plan { commit(plan) } }
        } message: {
            Text("This upload replaces or deletes \(plan?.changes.destructiveCount ?? 0) file(s) in the vault. Deleted files can be restored until the next cleanup.")
        }
        .confirmationDialog(discardEdit?.isRecovered == true ? "Delete these files?" : "Discard this edit?",
                            isPresented: Binding(get: { discardEdit != nil }, set: { if !$0 { discardEdit = nil } }),
                            presenting: discardEdit) { e in
            Button(e.isRecovered ? "Delete the Files" : "Discard My Edit", role: .destructive) {
                Task { await settle(.discard(e.path)) }
            }
        } message: { e in
            Text(e.isRecovered
                 ? "What is in \(e.path) is only on this Mac, and LockTight deletes it. This can't be undone."
                 : "Your edit to \(e.path) is thrown away. If the vault has an earlier version, that one stays.")
        }
        .confirmationDialog("Discard all Finder changes?", isPresented: $confirmDiscard) {
            Button("Discard", role: .destructive) { Task { await discard() } }
        } message: {
            Text("Files you added or changed in Finder since the last upload are thrown away. This can't be undone.")
        }
    }

    func load() async {
        guard let c = model.control else { return }
        loading = true
        defer { loading = false }
        do {
            plan = try await c.send(.changes, as: PlanReply.self, timeout: 120)
        } catch {
            model.show(error)
        }
    }

    func commit(_ p: PlanReply) {
        guard let c = model.control else { return }
        Task {
            do {
                try await c.send(.commit(token: p.token))
                plan = nil
                await model.poll()
            } catch {
                // Something changed since the preview: it shows what there is now.
                model.show(error)
                await load()
            }
        }
    }

    func discard() async { await settle(.discard()) }

    /// Discard changes, or keep an edit that is held back, and show what remains.
    func settle(_ request: ControlRequest) async {
        guard let c = model.control else { return }
        do {
            try await c.send(request, timeout: 60)
            await load()
            await model.poll()
        } catch {
            model.show(error)
        }
    }
}

/// What happened to waiting Finder changes that the person did not do, until they have seen it.
struct NotesCard: View {
    let notes: [String]
    let seen: () -> Void

    var body: some View {
        Card("What happened", symbol: "info.circle.fill", tint: .sky) {
            VStack(alignment: .leading, spacing: 6) {
                ForEach(Array(notes.prefix(20).enumerated()), id: \.offset) { _, n in
                    Text(n).fixedSize(horizontal: false, vertical: true)
                }
                if notes.count > 20 { Text("and \(notes.count - 20) more").foregroundStyle(.secondary) }
                HStack {
                    Spacer()
                    Button("OK", action: seen)
                }
            }
        }
    }
}

/// Finder edits that are held back: LockTight or the Mac stopped before the file was safely on disk,
/// or an older version did not record which item in the vault they belong to. Uploading one could
/// replace a good file with a broken or a wrong one, so each waits for a decision.
struct IncompleteEditsCard: View {
    let edits: [LeftOut]
    let keep: (String) -> Void
    let discard: (LeftOut) -> Void

    var body: some View {
        Card(tint: .peach) {
            VStack(alignment: .leading, spacing: 8) {
                Label(edits.count == 1 ? "One Finder edit is held back" : "\(edits.count) Finder edits are held back",
                      systemImage: "exclamationmark.triangle")
                    .font(.headline)
                Text("LockTight does not upload these until you decide, and the vault keeps its last version. The reason is under each name. If part of a file is missing, you can also save it again from the app you made it in. If the vault has another version, you can also give yours another name in Finder: then both stay.")
                    .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                ForEach(edits.prefix(20), id: \.path) { e in
                    HStack(alignment: .firstTextBaseline) {
                        VStack(alignment: .leading, spacing: 1) {
                            Text(e.path).lineLimit(1).truncationMode(.middle)
                            Text(e.reason).font(.caption).foregroundStyle(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        Spacer(minLength: 12)
                        if e.isRecovered {
                            Button("Keep the Folder") { keep(e.path) }
                            Button("Delete the Files…") { discard(e) }
                        } else {
                            Button(e.replacesAnother ? "Replace with Mine" : e.isWhole ? "Keep My Edit" : "Keep What Is Left") { keep(e.path) }
                            Button("Discard My Edit…") { discard(e) }
                        }
                    }
                }
                if edits.count > 20 {
                    Text("and \(edits.count - 20) more").foregroundStyle(.secondary)
                }
            }
        }
    }
}

// MARK: - Upload

/// Drag files here: they are read where they are, encrypted and uploaded, without a copy on
/// this Mac first.
struct UploadView: View {
    @Environment(AppModel.self) private var model
    @State private var dest = "/"
    @State private var urls: [URL] = []
    @State private var plan: PlanReply?
    @State private var planning = false
    @State private var dropTargeted = false

    var staged: Int { model.status?.stagedItems ?? 0 }

    var body: some View {
        Page(.upload, scrolls: false,
             subtitle: "Files are read where they are, encrypted and uploaded. Nothing is copied to this Mac first.") {
            if let j = model.job {
                Card { JobProgressView(job: j) }
            }
            WriteStateBanners()
            if staged > 0 {
                Label("Upload or discard your \(staged) Finder change\(staged == 1 ? "" : "s") first (Finder Changes), so the two can't conflict.",
                      systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(Tint.peach.base)
            }
            HStack {
                Text("Into vault folder")
                TextField("/", text: $dest).textFieldStyle(.roundedBorder).frame(maxWidth: 280)
            }
            if let plan {
                DiffView(changes: plan.changes, summary: plan.summary)
                HStack {
                    Button("Cancel") { reset() }
                    Spacer()
                    Button("Upload") { upload(plan) }
                        .buttonStyle(.borderedProminent)
                        .disabled(plan.empty || model.jobRunning || staged > 0 || model.status?.takesNoFiles == true)
                }
            } else {
                dropZone
            }
        }
    }

    var dropZone: some View {
        VStack(spacing: 10) {
            if planning {
                ProgressView("Preparing the preview…")
            } else {
                TintIcon(symbol: "square.and.arrow.up.fill", tint: .mint, size: 48)
                Text("Drop files or folders here").font(.headline)
                Button("Choose…", action: choose)
            }
        }
        // Fills the page's free height: a bigger target, and no dead space under it.
        .frame(maxWidth: .infinity, minHeight: 220, maxHeight: .infinity)
        .background(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .fill(dropTargeted ? Tint.mint.base.opacity(0.16) : Tint.mint.soft)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .strokeBorder(style: StrokeStyle(lineWidth: 2, dash: [7]))
                .foregroundStyle(Tint.mint.base.opacity(dropTargeted ? 0.9 : 0.4))
        )
        .onDrop(of: [.fileURL], isTargeted: $dropTargeted) { providers in
            Task { await accept(providers) }
            return true
        }
        .disabled(staged > 0 || model.jobRunning || model.status?.takesNoFiles == true)
    }

    func choose() {
        let p = NSOpenPanel()
        p.canChooseFiles = true
        p.canChooseDirectories = true
        p.allowsMultipleSelection = true
        p.prompt = "Preview Upload"
        if p.runModal() == .OK {
            Task { await preview(p.urls) }
        }
    }

    func accept(_ providers: [NSItemProvider]) async {
        var got: [URL] = []
        for pr in providers {
            if let url = await withCheckedContinuation({ (c: CheckedContinuation<URL?, Never>) in
                _ = pr.loadObject(ofClass: URL.self) { u, _ in c.resume(returning: u) }
            }) {
                got.append(url)
            }
        }
        await preview(got)
    }

    func preview(_ list: [URL]) async {
        guard let c = model.control, !list.isEmpty else { return }
        if list.contains(where: { model.vaultPath(for: $0) != nil }) {
            model.show("Those files are already in the vault. To copy within the vault, use Finder.", error: true)
            return
        }
        urls = list
        planning = true
        defer { planning = false }
        let d = dest.hasPrefix("/") ? dest : "/" + dest
        do {
            plan = try await c.send(.uploadPlan(paths: list.map(\.path), dest: d), as: PlanReply.self,
                                    timeout: 600)
        } catch {
            model.show(error)
        }
    }

    func upload(_ p: PlanReply) {
        guard let c = model.control else { return }
        Task {
            do {
                try await c.send(.upload(token: p.token))
                reset()
                await model.poll()
            } catch {
                // Something changed since the preview: show what there is now.
                model.show(error)
                plan = nil
                await preview(urls)
            }
        }
    }

    func reset() {
        plan = nil
        urls = []
    }
}

// MARK: - Offline files

struct OfflineView: View {
    @Environment(AppModel.self) private var model
    @State private var pins: [String] = []
    @State private var dropTargeted = false
    @State private var busy = false

    var body: some View {
        Page(.offline, scrolls: false,
             subtitle: "Files and folders kept on this Mac, encrypted, so they open without Internet. They do not count toward the SSD cache limit.") {
            if let st = model.status {
                Text("\(Fmt.bytes(st.ssd.pinnedBytes)) kept offline" + (st.ssd.diskFree.map { " · \(Fmt.bytes($0)) free on this Mac (keeping files offline always leaves 5 GB free)" } ?? "") + " · cache \(Fmt.bytes(st.ssd.bytes)) of \(Fmt.bytes(st.ssd.cap))")
                    .foregroundStyle(.secondary)
                if let left = st.inUse?.offlineLeft {
                    HStack(spacing: 8) {
                        ProgressView().controlSize(.small)
                        Text("Downloading: \(Fmt.bytes(left)) left. It goes on by itself after a lock or a lost connection.")
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                } else if let p = st.offlineProblem {
                    Label("Not all of this is on this Mac yet: \(p). LockTight tries again every 10 minutes.", systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(Tint.peach.base)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            List {
                ForEach(pins, id: \.self) { p in
                    HStack {
                        Image(systemName: "pin.fill").foregroundStyle(Tint.peach.base)
                        Text(p).lineLimit(1).truncationMode(.middle)
                        Spacer()
                        Button("Remove") { Task { await unpin(p) } }
                    }
                }
            }
            .listStyle(.inset(alternatesRowBackgrounds: true))
            .overlay {
                if pins.isEmpty {
                    ContentUnavailableView("Nothing kept offline", systemImage: "pin.slash",
                                           description: Text("Drop files from ~/LockTight here, or choose them."))
                }
            }
            .onDrop(of: [.fileURL], isTargeted: $dropTargeted) { providers in
                Task { await accept(providers) }
                return true
            }
            HStack {
                if busy { ProgressView().controlSize(.small) }
                Spacer()
                Button("Make Available Offline…", action: choose)
            }
        }
        .task { await load() }
    }

    func load() async {
        guard let c = model.control else { return }
        do { pins = try await c.send(.pins, as: PinsReply.self).pins } catch { model.show(error) }
    }

    func choose() {
        guard let mp = model.mountpoint else { return }
        let p = NSOpenPanel()
        p.canChooseFiles = true
        p.canChooseDirectories = true
        p.allowsMultipleSelection = true
        p.directoryURL = URL(fileURLWithPath: mp)
        p.prompt = "Keep Offline"
        if p.runModal() == .OK {
            Task { await pin(p.urls) }
        }
    }

    func accept(_ providers: [NSItemProvider]) async {
        var got: [URL] = []
        for pr in providers {
            if let url = await withCheckedContinuation({ (c: CheckedContinuation<URL?, Never>) in
                _ = pr.loadObject(ofClass: URL.self) { u, _ in c.resume(returning: u) }
            }) {
                got.append(url)
            }
        }
        await pin(got)
    }

    func pin(_ urls: [URL]) async {
        guard let c = model.control else { return }
        let paths = urls.compactMap { model.vaultPath(for: $0) }
        if paths.count < urls.count {
            model.show("Only files inside ~/LockTight can be kept offline.", error: true)
        }
        busy = true
        defer { busy = false }
        for p in paths {
            // Only what has to be downloaded is worked out here. That takes a moment for a big folder.
            do { try await c.send(.pin(p), timeout: 300) } catch { model.show(error) }
        }
        await load()
        await model.poll()
    }

    func unpin(_ p: String) async {
        guard let c = model.control else { return }
        do { try await c.send(.unpin(p)) } catch { model.show(error) }
        await load()
    }
}

// MARK: - Check & Repair

/// The resumable Full Check (plan §11) and parity repair (§10).
struct CheckView: View {
    @Environment(AppModel.self) private var model
    @State private var notice: CheckPlanReply?
    @State private var quick = false
    @State private var maxRate: UInt64 = 0
    @State private var repair: RepairPlanReply?
    @State private var busy = false
    @State private var recoveringCatalog = false

    static let rates: [(String, UInt64)] = [("No limit", 0), ("1 MB/s", 1_000_000),
                                            ("5 MB/s", 5_000_000), ("20 MB/s", 20_000_000)]

    var lastCheck: CheckJobData? {
        guard let j = model.status?.lastJob, j.kind == "check", j.ok else { return nil }
        return j.data.decode(CheckJobData.self)
    }

    var body: some View {
        Page(.check,
             subtitle: "A Full Check downloads every blob and verifies it. Parity can rebuild up to two damaged blobs in each group.") {
            Group {
                VStack(alignment: .leading, spacing: 14) {
                    if let j = model.job, j.kind == "check" {
                        Card {
                            JobProgressView(job: j)
                            HStack {
                                Spacer()
                                Button("Pause") { Task { await pause() } }.disabled(j.pausing)
                            }
                        }
                    } else if let j = model.job {
                        Card { JobProgressView(job: j) }
                    } else if model.checkWaitsForNetwork {
                        Card(tint: .peach) {
                            HStack {
                                Label("The Full Check is waiting: this Mac is on \(model.network.description). It continues by itself on an ordinary network.",
                                      systemImage: "antenna.radiowaves.left.and.right.slash")
                                    .fixedSize(horizontal: false, vertical: true)
                                Spacer()
                                Button("Don't Wait") { Task { await pause() } }
                            }
                        }
                    } else {
                        startBox
                    }
                    if let r = lastCheck { reportBox(r) }
                    repairBox
                }
            }
        }
        .sheet(isPresented: $recoveringCatalog) { CatalogRecoverySheet(shown: $recoveringCatalog) }
    }

    @ViewBuilder
    var startBox: some View {
        Card("Full Check", symbol: "magnifyingglass", tint: .mint) {
            VStack(alignment: .leading, spacing: 10) {
                if let n = notice {
                    Label("This downloads \(Fmt.bytes(n.bytesRemaining)) (\(n.objectsRemaining) of \(n.objectsTotal) objects)\(n.estSecs.map { ", " + Fmt.duration($0) } ?? ""). It can use a lot of Internet data. You can pause it and continue later without downloading again what was checked.",
                          systemImage: "antenna.radiowaves.left.and.right")
                        .fixedSize(horizontal: false, vertical: true)
                    if !n.notice.isEmpty {
                        // It says so when a paused check cannot be continued after this one.
                        Text(n.notice).font(.caption)
                            .foregroundStyle(n.discards == nil ? .secondary : .primary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    HStack {
                        Picker("Speed limit", selection: $maxRate) {
                            ForEach(Self.rates, id: \.1) { Text($0.0).tag($0.1) }
                        }
                        .frame(maxWidth: 220)
                        Spacer()
                        Button("Cancel") { notice = nil }
                        if n.resuming {
                            Button("Start Over") { Task { await start(restart: true) } }
                        }
                        Button(n.resuming ? "Continue Check" : "Start Check") {
                            Task { await start(restart: false) }
                        }
                        .buttonStyle(.borderedProminent)
                    }
                } else {
                    Toggle("Quick check: a random 5% of blobs", isOn: $quick)
                    HStack {
                        Spacer()
                        Button("Full Check…") { Task { await plan() } }
                            .buttonStyle(.borderedProminent)
                            .disabled(busy)
                    }
                }
            }
        }
    }

    func reportBox(_ d: CheckJobData) -> some View {
        let r = d.report
        return Card("Last check", symbol: d.clean || !d.finished ? "checkmark.seal.fill" : "exclamationmark.octagon.fill",
                    tint: d.clean || !d.finished ? .mint : .rose) {
            VStack(alignment: .leading, spacing: 8) {
                if !d.finished {
                    Label("Paused after \(r.objectsChecked) objects (\(Fmt.bytes(r.bytesDownloaded)) downloaded).",
                          systemImage: "pause.circle")
                } else if d.clean {
                    Label("Everything checked is intact: \(r.filesVerified) files verified, \(Fmt.bytes(r.bytesDownloaded)) downloaded\(r.sample != nil ? " (sample)" : "").",
                          systemImage: "checkmark.seal.fill").foregroundStyle(Tint.mint.base)
                } else {
                    Label("Problems found. Nothing was changed or deleted.", systemImage: "exclamationmark.octagon.fill")
                        .foregroundStyle(Tint.rose.base)
                    ForEach(r.controlProblems, id: \.self) { Text("• " + $0) }
                    ForEach(r.damagedBlobs) { b in Text("• Blob \(b.blob.prefix(12))…: \(b.description)") }
                    ForEach(r.damagedParity) { p in
                        Text("• Parity \(p.object.prefix(12))…: \(p.missing ? "missing" : "damaged")")
                    }
                    if !r.filesAffected.isEmpty {
                        Text("Files affected (\(r.filesAffected.count)):").font(.callout.weight(.medium))
                        ForEach(r.filesAffected.prefix(50), id: \.self) {
                            Text($0).font(.callout.monospaced()).textSelection(.enabled)
                        }
                    }
                    ForEach(r.filesBad, id: \.self) { Text("• Checksum mismatch: " + $0) }
                }
                if d.finished, r.sample == nil, r.filesUnverified > 0 {
                    Label("\(r.filesUnverified) \(r.filesUnverified == 1 ? "file was" : "files were") not checked completely, because the vault changed meanwhile or the check was cut off. The next full check includes \(r.filesUnverified == 1 ? "it" : "them").",
                          systemImage: "questionmark.circle").foregroundStyle(Tint.peach.base)
                }
                ForEach(r.notes, id: \.self) { Text($0).font(.caption).foregroundStyle(.secondary) }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    @ViewBuilder
    var repairBox: some View {
        Card("Repair", symbol: "wrench.and.screwdriver.fill", tint: .lavender) {
            VStack(alignment: .leading, spacing: 10) {
                if let rp = repair {
                    if rp.empty && rp.unrepairable.isEmpty {
                        Label("Nothing needs repair.", systemImage: "checkmark.circle.fill")
                        .foregroundStyle(Tint.mint.base)
                    } else {
                        if !rp.empty {
                            Text(rp.summary).font(.headline)
                            Text("Downloads \(Fmt.bytes(rp.downloadBytes)), uploads \(Fmt.bytes(rp.uploadBytes)). Damaged blobs go to \(model.trash.name), never deleted outright.")
                                .foregroundStyle(.secondary)
                            Text(rp.diff).font(.caption.monospaced()).textSelection(.enabled)
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                        ForEach(rp.unrepairable) { u in
                            Text(u.line).foregroundStyle(Tint.rose.base)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                    HStack {
                        Spacer()
                        Button("Close") { repair = nil }
                        if !rp.empty {
                            Button("Repair") { Task { await runRepair(rp) } }
                                .buttonStyle(.borderedProminent)
                                .disabled(model.jobRunning)
                        }
                    }
                } else {
                    if let j = model.status?.lastJob, j.kind == "repair", j.ok,
                       let left = j.data.decode(RepairJobData.self)?.failed, !left.isEmpty {
                        Label("The last repair could not rebuild everything. What it could not rebuild is as it was.",
                              systemImage: "exclamationmark.octagon.fill").foregroundStyle(Tint.rose.base)
                        ForEach(left) { u in
                            Text(u.line).fixedSize(horizontal: false, vertical: true)
                        }
                    }
                    HStack {
                        Text("Rebuild damaged or missing blobs from parity (shows what it will do first).")
                            .foregroundStyle(.secondary)
                        Spacer()
                        Button("Repair…") { Task { await planRepair() } }.disabled(busy || model.jobRunning)
                    }
                }
                // A lost list is not for a repair, which then points here.
                if repair?.unrepairable.isEmpty != true {
                    HStack {
                        Text("The vault's newest file list is missing? Publish this Mac's checked copy.")
                            .font(.caption).foregroundStyle(.secondary)
                        Spacer()
                        Button("Restore File List…") { recoveringCatalog = true }
                            .controlSize(.small)
                            .disabled(model.jobRunning)
                    }
                }
            }
        }
    }

    func plan() async {
        guard let c = model.control else { return }
        busy = true
        defer { busy = false }
        do {
            notice = try await c.send(.checkPlan(sample: quick ? 0.05 : nil), as: CheckPlanReply.self, timeout: 120)
        } catch {
            model.show(error)
        }
    }

    func start(restart: Bool) async {
        await model.startCheck(sample: quick ? 0.05 : nil, maxRate: maxRate == 0 ? nil : maxRate,
                               restart: restart)
        notice = nil
    }

    func pause() async {
        await model.pauseCheck()
    }

    func planRepair() async {
        guard let c = model.control else { return }
        busy = true
        defer { busy = false }
        do {
            repair = try await c.send(.repairPlan, as: RepairPlanReply.self, timeout: 600)
        } catch {
            model.show(error)
        }
    }

    func runRepair(_ rp: RepairPlanReply) async {
        guard let c = model.control else { return }
        do {
            try await c.send(.repair(token: rp.token))
            repair = nil
            await model.poll()
        } catch {
            // Something changed since the preview: show what there is now.
            model.show(error)
            repair = nil
            await planRepair()
        }
    }
}

// MARK: - Internet speed

struct InternetSpeedView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Page(.speed, subtitle: "How hard LockTight uses your connection. Switch at any time: reading files in Finder changes at once; uploads, restores and checks change from the next one.") {
            VStack(alignment: .leading, spacing: 12) {
                ForEach(InternetMode.allCases) { m in modeCard(m) }
                now
            }
        }
    }

    func tint(_ m: InternetMode) -> Tint {
        switch m {
        case .slow: return .butter
        case .normal: return .sky
        case .fast: return .mint
        }
    }

    @ViewBuilder
    func modeCard(_ m: InternetMode) -> some View {
        let on = model.settings.internetMode == m
        Button {
            Task { await model.setMode(m) }
        } label: {
            Card(m.title, symbol: m.symbol, tint: tint(m)) {
                Text(m.bestFor).font(.callout.weight(.medium))
                VStack(alignment: .leading, spacing: 4) {
                    ForEach(m.details, id: \.self) { d in
                        HStack(alignment: .firstTextBaseline, spacing: 6) {
                            Circle().fill(tint(m).base).frame(width: 5, height: 5)
                            Text(d).foregroundStyle(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                }
            } accessory: {
                if on {
                    Label("In use", systemImage: "checkmark.circle.fill")
                        .foregroundStyle(tint(m).base)
                        .font(.callout.weight(.semibold))
                } else {
                    Text("Use this mode").font(.callout).foregroundStyle(.secondary)
                }
            }
            .overlay(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .strokeBorder(tint(m).base, lineWidth: on ? 2 : 0)
            )
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityLabel("\(m.title). \(m.bestFor)")
        .accessibilityAddTraits(on ? .isSelected : [])
    }

    @ViewBuilder
    var now: some View {
        if let st = model.status {
            let d = st.downloadsAtOnce ?? st.internetMode.downloads
            let u = st.uploadsAtOnce ?? st.internetMode.uploads
            Label("Right now: \(st.internetMode.title), \(d) downloads and \(u) upload\(u == 1 ? "" : "s") at a time. Downloaded since unlocking: \(Fmt.bytes(st.transfer.bytesDownloaded)).",
                  systemImage: "info.circle")
                .foregroundStyle(.secondary)
        } else {
            Label("The mode applies while the vault is unlocked. Your choice is kept for the next unlock.",
                  systemImage: "info.circle")
                .foregroundStyle(.secondary)
        }
    }
}
