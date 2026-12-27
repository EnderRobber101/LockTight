import AppKit
import LockTightKit
import SwiftUI

extension AppModel {
    /// Delete a vault or remove it from this Mac (see `Removal`). Locks first. If the person has to
    /// decide something, nothing is gone yet, and `removal` asks.
    func remove(_ r: Removal) async {
        guard let cli, removing == nil else { return }
        await lockNow()
        guard phase == .locked else { return }
        let v = r.vault
        var folder: URL?
        if case .save(let to, _) = r.onlyHere { folder = to }
        removing = switch (folder, r.kind) {
        case (let to?, _): "Copying files to “\(to.lastPathComponent)”…"
        case (nil, .delete): "Deleting the vault…"
        case (nil, .remove): "Looking at what is only on this Mac…"
        }
        defer { removing = nil }
        do {
            let end = try await cli.run(r.arguments, vault: v.id, json: true,
                                        secrets: r.passphrase.map { ["PASSPHRASE": $0] } ?? [:])
            switch r.answer(end) {
            case .done(let did):
                quickStore.remove(vaultId: v.id)
                settings.selectedVault = nil
                stopped = nil
                removing = nil
                await refreshVaults()
                show(told(r, did, folder))
            case .question(let q):
                removal = r.asking(q)
            case .failed(let e) where r.question != nil:
                // Such as a wrong passphrase, or a folder that has files in it.
                var again = r.asking(r.question, problem: e.localizedDescription)
                if r.kind == .remove { again.passphrase = nil }
                removal = again
            case .failed(.signedOut(let why)) where r.kind == .remove:
                // The page did not say that LockTight cannot look into Google Drive.
                noteSignedOut()
                show(why.prefix(1).uppercased() + why.dropFirst() + ".", error: true)
            case .failed(let e):
                if [CLIResult.storageGoneStatus, CLIResult.vaultGoneStatus].contains(end.status) {
                    // The locked page says it, and what can be done.
                    stopped = Stopped(vault: v.id, status: end.status, said: end.errorMessage)
                } else {
                    show(e)
                }
                await refreshVaults()
            }
        } catch {
            show(error)
            await refreshVaults()
        }
    }

    private func told(_ r: Removal, _ did: RemovedReply?, _ folder: URL?) -> String {
        var text = switch r.kind {
        case .delete: "Vault deleted. Its files are in the trash. \(TrashPlace(of: r.vault.backend).about)"
        case .remove: "\(r.vault.title) is no longer on this Mac."
        }
        if let folder { text += " What only this Mac had is in \(folder.lastPathComponent)." }
        if let n = did?.renamed, n > 0 {
            text += " \(n) of the copies \(n == 1 ? "has" : "have") another name than in the vault."
        }
        return text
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
                    let r = Removal(.delete, vault, passphrase: passphrase)
                    shown = false
                    Task { await model.remove(r) }
                }
                .disabled(typed.trimmingCharacters(in: .whitespaces) != vault.shortId || passphrase.isEmpty)
            }
        }
        .padding(22)
        .frame(width: 460)
    }
}

/// On the locked page: the vault's files are not where they were. Usually its disk is not connected.
struct FilesGoneCard: View {
    @Environment(AppModel.self) private var model
    @State private var removing = false

    static let symbol = "externaldrive.badge.questionmark"

    static func title(_ model: AppModel) -> String {
        model.storageGone != nil ? "The vault's folder is not there" : "The vault's files are not there any more"
    }

    var body: some View {
        Card(FilesGoneCard.title(model), symbol: FilesGoneCard.symbol, tint: .peach) {
            VStack(alignment: .leading, spacing: 8) {
                if let why = model.storageGone ?? model.vaultGone, !why.isEmpty {
                    Text(why.prefix(1).uppercased() + why.dropFirst() + (why.hasSuffix(".") ? "" : "."))
                        .fixedSize(horizontal: false, vertical: true)
                }
                Text("If \(model.storageGone != nil ? "the folder is" : "they are") gone for good, you can remove the vault from this Mac. LockTight first shows what only this Mac still has.")
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                HStack {
                    Spacer()
                    Button("Remove from This Mac…") { removing = true }
                        .disabled(model.phase != .locked)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .sheet(isPresented: $removing) {
            if let v = model.vault { RemoveVaultSheet(vault: v, shown: $removing) }
        }
    }
}

/// Remove from This Mac: type the vault's short ID.
struct RemoveVaultSheet: View {
    @Environment(AppModel.self) private var model
    let vault: VaultEntry
    @Binding var shown: Bool
    @State private var typed = ""

    private var signedOut: Bool { vault.backend == "drive" && model.googleSignedOut }

    /// Why nobody can say now whether the vault's files still exist.
    private var cannotLook: LocalizedStringKey? {
        if signedOut {
            return "LockTight is signed out of Google, so it cannot look whether the files are still there. **If the Google account still exists, cancel and sign in first.**"
        }
        if model.storageGone != nil {
            return "LockTight cannot look into a folder that is not there. **If it is on a disk or a server that you still have, cancel and connect that first.**"
        }
        return nil
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                TintIcon(symbol: "minus.circle.fill", tint: .rose, size: 30)
                Text("Remove this vault from this Mac?").font(.title3.weight(.semibold))
            }
            Text("This is for a vault whose files are gone for good: its disk is lost or broken, another Mac deleted it, or its Google account does not exist any more.")
                .fixedSize(horizontal: false, vertical: true)
            Text("LockTight removes everything that it keeps of \(vault.titleWithId) on this Mac: its keys, its list of files and its cache. It changes nothing in \(vault.place)\(cannotLook == nil ? ", and it stops if the vault's files are there after all" : "").")
                .fixedSize(horizontal: false, vertical: true)
            if let cannotLook {
                Text(cannotLook)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Text("If the files turn up again, only the vault's 24 recovery words open them.")
                .fixedSize(horizontal: false, vertical: true)
            Text("If something is only on this Mac, LockTight shows it first and removes nothing yet. Type **\(vault.shortId)** to confirm.")
                .fixedSize(horizontal: false, vertical: true)
            TextField(vault.shortId, text: $typed)
                .font(.body.monospaced())
            HStack {
                Spacer()
                Button("Cancel") { shown = false }
                    .keyboardShortcut(.cancelAction)
                Button("Remove from This Mac", role: .destructive) {
                    // The last try to unlock had the keys, and found no file of the vault.
                    var r = Removal(.remove, vault, withoutPassphrase: model.vaultGone != nil)
                    r.signedOut = signedOut
                    shown = false
                    model.forgotten = nil
                    Task { await model.remove(r) }
                }
                .disabled(typed.trimmingCharacters(in: .whitespaces) != vault.shortId)
            }
        }
        .padding(22)
        .frame(width: 480)
    }
}

/// Deleting or removing a vault stopped with a question. Nothing is gone yet.
struct RemovalQuestionSheet: View {
    @Environment(AppModel.self) private var model
    let removal: Removal
    @State private var passphrase = ""

    private var vault: VaultEntry { removal.vault }
    private var deleting: Bool { removal.kind == .delete }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            switch removal.question {
            case .onlyHere(let left): onlyHere(left)
            case .noList: noList
            case .passphrase: whoseFiles
            case nil: EmptyView()
            }
        }
        .padding(22)
        .frame(width: 540)
        .onDisappear { passphrase = "" }
    }

    // MARK: What is only on this Mac

    @ViewBuilder
    private func onlyHere(_ left: OnlyHereReply) -> some View {
        let failed = left.failedCount > 0
        heading(failed ? "Some files could not be copied"
            : left.fileCount > 0 || left.listDamaged ? "Some files are only on this Mac"
            : "Some changes are only on this Mac")
        if failed {
            paragraph("The other files are in the folder that you chose. \(nothingYet) These files are damaged on this Mac:")
        } else if deleting {
            paragraph("\(nothingYet) Deleting \(vault.titleWithId) removes this for good. It does not go to the trash.")
        } else {
            paragraph("\(nothingYet) Removing \(vault.titleWithId) from this Mac removes this for good.")
        }
        lists(left)
        if left.listDamaged {
            paragraph("This Mac's list of the vault's files is damaged, so LockTight cannot say which of them it still has."
                + (removal.passphrase == nil ? " With the passphrase it can repair the list." : ""))
        }
        if left.unfinishedUpload {
            paragraph("An upload also stopped before it was finished. To keep it, cancel, unlock the vault and choose Resume Upload.")
        }
        // Only the keys open what is in the cache. (Delete Vault always has the passphrase.)
        let needsKey = !deleting && removal.passphrase == nil && !failed && (left.fileCount > 0 || left.listDamaged)
        if needsKey {
            if !left.listDamaged { paragraph("The files of the vault are encrypted. To copy them, LockTight needs the passphrase.") }
            passphraseField
        }
        problem
        HStack {
            cancel
            Spacer()
            Button(failed ? (deleting ? "Delete Anyway" : "Remove Anyway")
                : deleting ? "Discard and Delete Vault" : "Remove Without Saving", role: .destructive) { go { $0.onlyHere = .discard } }
            if failed {
                EmptyView()
            } else if needsKey, left.listDamaged, !passphrase.isEmpty {
                Button("Repair the List…") { go { $0.passphrase = passphrase } }
            } else if needsKey, passphrase.isEmpty {
                if left.changesHaveFiles {
                    Button("Save Only the Changes, Then Remove…") { save(left) { $0.withoutPassphrase = true } }
                }
            } else if left.changesHaveFiles || left.fileCount > 0 {
                Button(deleting ? "Save to a Folder, Then Delete…" : "Save to a Folder, Then Remove…") {
                    save(left) { if needsKey { $0.passphrase = passphrase } }
                }
            }
        }
    }

    private var nothingYet: String { deleting ? "Nothing was deleted yet." : "Nothing was removed yet." }

    @ViewBuilder
    private func lists(_ left: OnlyHereReply) -> some View {
        let changes = left.saved ? [] : left.items.map(\.text)
        let files = left.saved ? [] : left.files.map { "\($0.path) (\(Fmt.bytes($0.size)))" }
        let failed = left.failed.map { "\($0.path): \($0.why)" }
        if !(changes.isEmpty && files.isEmpty && failed.isEmpty) {
            ScrollView {
                // (A lazy one is too short for its last rows, and nobody sees that they are missing.)
                VStack(alignment: .leading, spacing: 4) {
                    part("Finder changes that were never uploaded", changes, of: changes.count)
                    part("Files of the vault that are nowhere else, \(Fmt.bytes(left.fileBytes))", files, of: left.fileCount)
                    part(nil, failed, of: left.failedCount)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .frame(maxHeight: 220)
        }
    }

    @ViewBuilder
    private func part(_ title: String?, _ lines: [String], of count: Int) -> some View {
        if !lines.isEmpty {
            if let title { Text(title).font(.callout.weight(.semibold)).padding(.top, 4) }
            ForEach(Array(lines.prefix(200).enumerated()), id: \.offset) { _, l in
                Text(l).font(.callout).fixedSize(horizontal: false, vertical: true)
            }
            if count > min(lines.count, 200) {
                Text("and \(count - min(lines.count, 200)) more").foregroundStyle(.secondary)
            }
        }
    }

    private func save(_ left: OnlyHereReply, _ change: (inout Removal) -> Void) {
        let p = NSSavePanel()
        p.message = "LockTight makes this folder and copies the files into it. It \(deleting ? "deletes the vault" : "removes the vault from this Mac") only after every copy was checked. The copies are not encrypted."
        p.nameFieldStringValue = "\(left.fileCount > 0 ? "Files" : "Unsent changes") from \(vault.shortId)"
        p.prompt = deleting ? "Save and Delete Vault" : "Save and Remove"
        guard p.runModal() == .OK, let url = p.url else { return }
        go {
            change(&$0)
            // The person saw the rest. A copy of a file from the vault can fail, and then LockTight
            // asks once more.
            $0.onlyHere = .save(url, restToo: deleting && left.fileCount == 0)
        }
    }

    // MARK: The other questions

    @ViewBuilder
    private var noList: some View {
        heading("The newest file list is missing")
        paragraph("\(nothingYet) The newest file list of \(vault.titleWithId) is not in \(vault.place). If only this Mac has it, nobody can bring the vault's files back from the trash after this. To keep that possible, cancel and choose Restore File List first.")
        paragraph("If another Mac began to delete this vault and was cut off, the list is in the trash with the other files, and you can go on.")
        problem
        HStack {
            cancel
            Spacer()
            Button("Delete Anyway", role: .destructive) { go { $0.withoutList = true } }
        }
    }

    @ViewBuilder
    private var whoseFiles: some View {
        heading("LockTight needs the passphrase")
        paragraph("There are files in \(vault.place). Without the passphrase LockTight cannot tell whether any of them belong to \(vault.titleWithId). \(nothingYet)")
        passphraseField
        problem
        HStack {
            cancel
            Spacer()
            Button("Continue Without It", role: .destructive) { go { $0.withoutPassphrase = true } }
            Button("Continue") { go { $0.passphrase = passphrase } }
                .keyboardShortcut(.defaultAction)
                .disabled(passphrase.isEmpty)
        }
    }

    // MARK: Parts

    private func heading(_ text: String) -> some View {
        HStack(spacing: 10) {
            TintIcon(symbol: "exclamationmark.triangle.fill", tint: .peach, size: 30)
            Text(text).font(.title3.weight(.semibold))
        }
    }

    private func paragraph(_ text: String) -> some View {
        Text(text).fixedSize(horizontal: false, vertical: true)
    }

    private var passphraseField: some View {
        SecureField("Passphrase", text: $passphrase).textFieldStyle(.roundedBorder)
    }

    @ViewBuilder
    private var problem: some View {
        if let p = removal.problem {
            Label(p, systemImage: "exclamationmark.triangle.fill")
                .foregroundStyle(Tint.rose.base)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private var cancel: some View {
        Button("Cancel") { model.removal = nil }.keyboardShortcut(.cancelAction)
    }

    private func go(_ change: (inout Removal) -> Void) {
        var r = removal
        change(&r)
        model.removal = nil
        Task { await model.remove(r) }
    }
}
