import LockTightKit
import SwiftUI

// Single-writer safety (developer handoff fixes 1 and 3): opening and syncing never write to
// Drive. Work an interruption left waits for a reviewed Resume Upload, and only one Mac (the
// writer) may change the vault.

/// Banners for work left unfinished and for a read-only Mac. Shown on Overview and Finder
/// Changes.
struct WriteStateBanners: View {
    @Environment(AppModel.self) private var model
    @State private var resuming = false
    @State private var takingOver = false

    var body: some View {
        if let st = model.status {
            if st.needsKit, !st.readOnly { KitCard() }
            if let p = st.pending, !p.isEmpty {
                Card("An earlier upload did not finish", symbol: "exclamationmark.arrow.circlepath", tint: .peach) {
                    HStack(alignment: .center) {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("LockTight stopped partway (\(p.summary)). Nothing more is uploaded until you review it.")
                                .fixedSize(horizontal: false, vertical: true)
                            if p.repairInterrupted && !p.resumable {
                                Text("Finish it from Check & Repair.")
                                    .font(.caption).foregroundStyle(.secondary)
                            }
                        }
                        Spacer()
                        if p.resumable {
                            Button("Review and Resume…") { resuming = true }
                                .buttonStyle(.borderedProminent)
                                .disabled(model.jobRunning)
                                .sheet(isPresented: $resuming) { ResumeSheet(shown: $resuming) }
                        } else {
                            Button("Open Check & Repair") { model.section = .check }
                        }
                    }
                }
            }
            if st.readOnly {
                Card("This Mac can only read this vault", symbol: "lock.doc", tint: .slate) {
                    HStack(alignment: .center) {
                        Text("Another Mac is the vault's writer. You can open and copy files here; changes made in Finder can't be uploaded from this Mac.")
                            .fixedSize(horizontal: false, vertical: true)
                        Spacer()
                        Button("Make This Mac the Writer…") { takingOver = true }
                            .disabled(model.jobRunning)
                            .sheet(isPresented: $takingOver) { TakeoverSheet(shown: $takingOver) }
                    }
                }
            }
        }
    }
}

/// Shows exactly what Resume Upload publishes and removes, then runs it.
struct ResumeSheet: View {
    @Environment(AppModel.self) private var model
    @Binding var shown: Bool
    @State private var plan: ResumePlanReply?
    @State private var failed: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                TintIcon(symbol: "exclamationmark.arrow.circlepath", tint: .peach, size: 30)
                Text("Resume the unfinished upload?").font(.title3.weight(.semibold))
            }
            if let p = plan {
                if p.empty {
                    Label("Nothing is left to finish.", systemImage: "checkmark.circle.fill")
                        .foregroundStyle(Tint.mint.base)
                } else {
                    if let v = p.publishVersion {
                        Text("This publishes version \(v) of the vault's file list (version \(p.remoteVersion) is published now). It makes these changes:")
                            .fixedSize(horizontal: false, vertical: true)
                        ScrollView {
                            DiffView(changes: p.changes, summary: p.summary)
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                        .frame(maxHeight: 260)
                    }
                    if p.removals > 0 {
                        Label("\(p.removals) object\(p.removals == 1 ? "" : "s") no longer used (\(Fmt.bytes(p.removalBytes))) move to \(model.trash.name).",
                              systemImage: "trash")
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
            } else if let f = failed {
                Label(f, systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(Tint.rose.base)
                    .fixedSize(horizontal: false, vertical: true)
            } else {
                HStack { ProgressView().controlSize(.small); Text("Comparing with what is stored…").foregroundStyle(.secondary) }
            }
            HStack {
                Spacer()
                Button("Cancel") { shown = false }
                    .keyboardShortcut(.cancelAction)
                if let p = plan, !p.empty {
                    Button("Resume Upload") { Task { await run(p) } }
                        .buttonStyle(.borderedProminent)
                        .disabled(model.jobRunning)
                }
            }
        }
        .padding(22)
        .frame(width: 520)
        .task { await load() }
    }

    func load() async {
        guard let c = model.control else { return }
        do {
            plan = try await c.send(.resumePlan, as: ResumePlanReply.self, timeout: 300)
        } catch {
            failed = error.localizedDescription
        }
    }

    func run(_ p: ResumePlanReply) async {
        guard let c = model.control else { return }
        do {
            try await c.send(.resume(token: p.token))
            shown = false
            await model.poll()
        } catch {
            model.show(error)
            await load()
        }
    }
}

/// Makes this Mac the vault's only writer, after the person confirms the old one stopped.
struct TakeoverSheet: View {
    @Environment(AppModel.self) private var model
    @Binding var shown: Bool
    @State private var plan: TakeoverPlanReply?
    @State private var failed: String?
    @State private var stopped = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                TintIcon(symbol: "lock.doc", tint: .slate, size: 30)
                Text("Make this Mac the writer?").font(.title3.weight(.semibold))
            }
            Text("Only one Mac can change a vault. That keeps two Macs from overwriting each other's work. After this, the Mac that writes now can only read; it notices the next time it syncs.")
                .fixedSize(horizontal: false, vertical: true)
            if let p = plan {
                if p.thisMacWrites {
                    Label("This Mac is already the writer.", systemImage: "checkmark.circle.fill")
                        .foregroundStyle(Tint.mint.base)
                } else if let t = p.otherBusyUntil {
                    Label("Another Mac is working on the vault right now (until about \(Fmt.date(t))). Stop LockTight there, wait for that time, then try again.",
                          systemImage: "clock.badge.exclamationmark")
                        .foregroundStyle(Tint.peach.base)
                        .fixedSize(horizontal: false, vertical: true)
                } else {
                    Toggle("LockTight has stopped on the Mac that writes now", isOn: $stopped)
                    Text("Quit LockTight there first, or make sure that Mac is turned off. Changes it hasn't uploaded stay on it and can't be uploaded afterward.")
                        .font(.caption).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            } else if let f = failed {
                Label(f, systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(Tint.rose.base)
                    .fixedSize(horizontal: false, vertical: true)
            } else {
                HStack { ProgressView().controlSize(.small); Text("Checking what is stored…").foregroundStyle(.secondary) }
            }
            HStack {
                Spacer()
                Button("Cancel") { shown = false }
                    .keyboardShortcut(.cancelAction)
                if let p = plan, !p.thisMacWrites, p.otherBusyUntil == nil {
                    Button("Make This Mac the Writer") { Task { await run(p) } }
                        .buttonStyle(.borderedProminent)
                        .disabled(!stopped || model.jobRunning)
                }
            }
        }
        .padding(22)
        .frame(width: 480)
        .task { await load() }
    }

    func load() async {
        guard let c = model.control else { return }
        do {
            plan = try await c.send(.takeoverPlan, as: TakeoverPlanReply.self, timeout: 120)
        } catch {
            failed = error.localizedDescription
        }
    }

    func run(_ p: TakeoverPlanReply) async {
        guard let c = model.control else { return }
        do {
            try await c.send(.takeOver(token: p.token, otherMacStopped: stopped))
            shown = false
            await model.poll()
        } catch {
            model.show(error)
            await load()
        }
    }
}

/// On the locked page: an ordinary unlock refuses, because Drive lost the newest file list.
struct FileListLostCard: View {
    @Environment(AppModel.self) private var model
    @State private var restoring = false
    @State private var deleting = false

    var body: some View {
        Card("The newest file list is missing", symbol: "doc.badge.arrow.up", tint: .lavender) {
            VStack(alignment: .leading, spacing: 8) {
                Text("The vault's newest file list is not in storage, or an older one is in its place. LockTight does not open it, so that nothing is overwritten. This Mac kept a copy and can put it back.")
                    .fixedSize(horizontal: false, vertical: true)
                if let why = model.fileListLost, !why.isEmpty {
                    Text(why).font(.caption).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                HStack {
                    Spacer()
                    Button("Delete Vault…", role: .destructive) { deleting = true }
                    Button("Restore File List…") { restoring = true }
                        .buttonStyle(.borderedProminent)
                }
                .disabled(model.phase != .locked)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .sheet(isPresented: $restoring) { CatalogRecoverySheet(shown: $restoring, locked: true) }
        .sheet(isPresented: $deleting) {
            if let v = model.vault { DeleteVaultSheet(vault: v, shown: $deleting) }
        }
    }
}

/// Puts this Mac's verified file list back when Drive's current one is missing or damaged. From
/// the locked vault it asks for the passphrase first.
struct CatalogRecoverySheet: View {
    @Environment(AppModel.self) private var model
    @Binding var shown: Bool
    var locked = false
    @State private var plan: CatalogRecoveryPlanReply?
    @State private var failed: String?
    @State private var working = false
    @State private var passphrase = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                TintIcon(symbol: "doc.badge.arrow.up", tint: .lavender, size: 30)
                Text("Restore the file list from this Mac?").font(.title3.weight(.semibold))
            }
            Text("Use this only when LockTight reports that the vault's newest file list is missing or went back to an older one. This Mac's copy is checked first.")
                .fixedSize(horizontal: false, vertical: true)
            if let p = plan {
                details(p)
            } else if working {
                HStack { ProgressView().controlSize(.small); Text("Checking what is stored…").foregroundStyle(.secondary) }
            } else if locked {
                SecureField("Passphrase", text: $passphrase)
                    .textFieldStyle(.roundedBorder)
                    .onSubmit { Task { await load() } }
            }
            if let f = failed {
                Label(f, systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(Tint.rose.base)
                    .fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                Spacer()
                Button("Cancel") { shown = false }
                    .keyboardShortcut(.cancelAction)
                    .disabled(working && plan != nil)
                if let p = plan {
                    if p.allowed {
                        Button("Put This Mac's Copy Back") { Task { await run(p) } }
                            .buttonStyle(.borderedProminent)
                            .disabled(working || model.jobRunning)
                    }
                } else if locked || failed != nil {
                    Button(locked ? "Check This Mac's Copy" : "Try Again") { Task { await load() } }
                        .buttonStyle(.borderedProminent)
                        .keyboardShortcut(.defaultAction)
                        .disabled(working || (locked && passphrase.isEmpty))
                }
            }
        }
        .padding(22)
        .frame(width: 500)
        .task { if !locked { await load() } }
        .onDisappear { passphrase = "" }
    }

    @ViewBuilder
    func details(_ p: CatalogRecoveryPlanReply) -> some View {
        Grid(alignment: .leading, horizontalSpacing: 14, verticalSpacing: 6) {
            GridRow {
                Text("This Mac's copy").foregroundStyle(.secondary)
                Text("Version \(p.localVersion)\(p.localCreated.map { ", made " + Fmt.date($0) } ?? "")")
            }
            GridRow {
                Text("Checked").foregroundStyle(.secondary)
                Text(p.signedCopy ? "The signed file, as it was published" : "This Mac's working copy, signed again")
            }
            GridRow {
                Text("In storage").foregroundStyle(.secondary)
                Text(p.remoteVersions.isEmpty ? "no copies"
                    : p.remoteVersions.map { "version \($0)" }.joined(separator: ", ")
                    + (p.remoteCopyDamaged ? " (this version's copy is damaged)" : ""))
            }
            GridRow {
                Text("Also missing").foregroundStyle(.secondary)
                Text(p.missingBlobs + p.missingParity == 0 ? "nothing"
                    : "\(p.missingBlobs) blobs and \(p.missingParity) parity files. Run Check & Repair afterwards.")
            }
        }
        if !p.affectedFiles.isEmpty {
            DisclosureGroup("\(p.affectedFiles.count) file\(p.affectedFiles.count == 1 ? " needs" : "s need") a missing blob") {
                ScrollView {
                    Text(p.affectedFiles.prefix(500).joined(separator: "\n"))
                        .font(.caption).textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .frame(maxHeight: 120)
            }
        }
        Label(p.reason, systemImage: p.allowed ? "checkmark.circle" : "xmark.octagon")
            .foregroundStyle(p.allowed ? Tint.mint.base : Tint.rose.base)
            .fixedSize(horizontal: false, vertical: true)
    }

    func load() async {
        guard !working else { return }
        working = true
        defer { working = false }
        failed = nil
        do {
            if locked {
                plan = try await model.planFileListRestore(secrets: ["PASSPHRASE": passphrase])
            } else if let c = model.control {
                plan = try await c.send(.catalogRecoveryPlan, as: CatalogRecoveryPlanReply.self, timeout: 300)
            }
        } catch {
            plan = nil
            failed = error.localizedDescription
        }
    }

    func run(_ p: CatalogRecoveryPlanReply) async {
        working = true
        do {
            if locked {
                try await model.restoreFileList(token: p.token, secrets: ["PASSPHRASE": passphrase])
                shown = false
                model.show("The file list is back in storage. Unlock the vault as usual.")
            } else if let c = model.control {
                try await c.send(.catalogRecovery(token: p.token))
                shown = false
                await model.poll()
            }
            working = false
        } catch {
            working = false
            await load()
            failed = error.localizedDescription
        }
    }
}

/// Account & Security: which Mac may change the vault.
struct WriterCard: View {
    @Environment(AppModel.self) private var model
    @State private var takingOver = false

    var body: some View {
        Card("Writer", symbol: "pencil.and.list.clipboard", tint: .slate) {
            VStack(alignment: .leading, spacing: 8) {
                if let st = model.status {
                    if st.readOnly {
                        Label("This Mac can only read. Another Mac is the writer.", systemImage: "lock.doc")
                    } else {
                        Label("This Mac is the writer: it is the only Mac that can change the vault.",
                              systemImage: "checkmark.circle.fill")
                            .foregroundStyle(Tint.mint.base)
                    }
                }
                Text("To change the vault from another Mac, stop LockTight here first, then choose Make This Mac the Writer on that Mac.")
                    .font(.caption).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                if model.status?.readOnly == true {
                    HStack {
                        Spacer()
                        Button("Make This Mac the Writer…") { takingOver = true }
                            .disabled(model.jobRunning)
                    }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .sheet(isPresented: $takingOver) { TakeoverSheet(shown: $takingOver) }
    }
}
