import AppKit
import LockTightKit
import SwiftUI

/// First run: connect Google Drive, then create a vault (and its recovery kit) or recover one.
struct SetupView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.openWindow) private var openWindow

    enum Step: Equatable {
        case drive
        case choose
        case create
        case recover
        case kit
        case confirm
    }

    @State private var step: Step = .drive
    @State private var drive: DriveStatus?
    @State private var backend = "drive"
    @State private var signIn: CLITask?
    @State private var checking = false
    @State private var working = false
    @State private var removing = false
    @State private var vaultName = ""
    @State private var passphrase = ""
    @State private var confirmPassphrase = ""
    @State private var wordsText = ""
    @State private var kit: InitReply?
    @State private var savedKit: URL?
    @State private var importedKit: URL?
    @State private var wroteDown = false
    @State private var positions: [Int] = []
    @State private var answers = ["", "", ""]
    /// New words for the vault that is open.
    private var forOpenVault = false
    /// A vault on this Mac that gets a new passphrase.
    private var forgotten: VaultEntry?

    init() {}

    init(forgotten v: VaultEntry) {
        _step = State(initialValue: .recover)
        _backend = State(initialValue: v.backend)
        forgotten = v
    }

    /// Go on with a vault whose recovery kit was never confirmed.
    init(resuming r: AppModel.ResumedSetup) {
        _step = State(initialValue: .kit)
        _kit = State(initialValue: r.kit)
        _passphrase = State(initialValue: r.passphrase ?? "")
        forOpenVault = r.passphrase == nil
    }

    /// For `--snapshot`: start at a step with sample state.
    init(previewStep: Step, drive: DriveStatus? = nil, kit: InitReply? = nil, passphrase: String = "", confirm: String = "",
         words: String = "", savedKit: URL? = nil, importedKit: URL? = nil)
    {
        _step = State(initialValue: previewStep)
        _drive = State(initialValue: drive)
        _kit = State(initialValue: kit)
        _passphrase = State(initialValue: passphrase)
        _confirmPassphrase = State(initialValue: confirm)
        _wordsText = State(initialValue: words)
        _savedKit = State(initialValue: savedKit)
        _importedKit = State(initialValue: importedKit)
    }

    var body: some View {
        Group {
            switch step {
            case .drive: driveStep
            case .choose: chooseStep
            case .create: createStep
            case .recover: recoverStep
            case .kit: if let kit { kitStep(kit) }
            case .confirm: if let kit { confirmStep(kit) }
            }
        }
        .task { await loadDrive() }
    }

    /// Leaves the pages when they were opened for one more vault. Not offered once a new vault
    /// exists: its recovery kit must be seen first.
    @ViewBuilder
    var cancelAdding: some View {
        if model.addingVault {
            Button("Cancel") { model.addingVault = false }
                .keyboardShortcut(.cancelAction)
                .disabled(signIn != nil)
        }
    }

    // MARK: Google Drive

    func loadDrive() async {
        guard let quick = await model.driveStatus() else { return }
        drive = quick
        guard quick.signedIn, step == .drive || step == .choose else { return }
        // Go on at once, and come back if Google says that the Drive API is still off.
        step = .choose
        checking = true
        let asked = await model.driveStatus(verify: true)
        checking = false
        if let asked, asked.apiOff == true, step == .choose, backend == "drive" {
            drive = asked
            step = .drive
        }
    }

    /// Ask Google again after the owner turned the Drive API on.
    func checkAgain() {
        checking = true
        Task {
            let asked = await model.driveStatus(verify: true)
            checking = false
            guard let asked else { return }
            drive = asked
            if asked.signedIn, asked.apiOff != true { step = .choose }
        }
    }

    var driveStep: some View {
        Page(title: "Connect Google Drive",
             subtitle: "LockTight stores only encrypted blobs, in one folder (My Drive/LockTight). It can see only the files it created.") {
            MisplacedCard()
            if signIn != nil {
                HStack {
                    ProgressView().controlSize(.small)
                    Text("Finish signing in in your browser. This page continues when you're done.")
                }
                Button("Cancel") { signIn?.cancel() }
            } else if drive?.signedIn == true, drive?.apiOff == true {
                DriveAPIOffCard(checking: checking, checkAgain: checkAgain)
            } else if drive?.configured == true {
                Text("Your Google Cloud project is set up. Sign in to allow LockTight to use Drive.")
                HStack(spacing: 8) {
                    Button("Sign In with Google") { runLogin(clientSecret: nil) }
                        .buttonStyle(.borderedProminent)
                    Button("Use Another File…") { chooseClientSecret() }
                }
            } else {
                GoogleGuide(chooseFile: chooseClientSecret)
            }
            DisclosureGroup("Testing without Google Drive") {
                VStack(alignment: .leading, spacing: 8) {
                    Text("Store the vault in a local folder instead. Use this only to try LockTight; nothing leaves this Mac.")
                        .foregroundStyle(.secondary)
                    Button("Use a Folder…") { chooseLocalFolder() }
                }
                .padding(.top, 6)
            }
            .frame(maxWidth: 520)
            cancelAdding
        }
    }

    func chooseClientSecret() {
        let p = NSOpenPanel()
        p.allowedContentTypes = [.json]
        p.message = "Choose the client_secret_….json file you downloaded from Google"
        if p.runModal() == .OK, let url = p.url {
            runLogin(clientSecret: url)
        }
    }

    func runLogin(clientSecret: URL?) {
        guard let cli = model.cli else { return }
        var args = ["drive", "login"]
        if let clientSecret { args += ["--client-secret", clientSecret.path] }
        let t = CLITask(cli: cli, args: args)
        signIn = t
        Task {
            do {
                let r = try await t.run()
                if r.status != 0 { model.show(r.errorMessage, error: true) }
            } catch {
                model.show(error)
            }
            signIn = nil
            await loadDrive()
        }
    }

    func chooseLocalFolder() {
        let p = NSOpenPanel()
        p.canChooseDirectories = true
        p.canChooseFiles = false
        p.canCreateDirectories = true
        p.prompt = "Use This Folder"
        if p.runModal() == .OK, let url = p.url {
            backend = "local:" + url.path
            step = .choose
        }
    }

    // MARK: Create or recover

    var chooseStep: some View {
        Page(title: model.addingVault ? "Add Another Vault" : "Set Up This Mac",
             subtitle: backend == "drive" ? "Google Drive is connected." : "Using the folder \(backend.dropFirst(6)).",
             showsSignIn: backend == "drive") {
            MisplacedCard()
            HStack(alignment: .top, spacing: 16) {
                choice("Create a New Vault", "plus.circle",
                       "Start fresh. You'll get a 24-word recovery kit to print or write down.") { step = .create }
                choice("Recover with My Recovery Kit", "key",
                       model.addingVault
                           ? "The vault isn't on this Mac, and you have its 24 words or its text file."
                           : "This is a new or replacement Mac and you have your 24 words.") { step = .recover }
            }
            if model.addingVault {
                Text("The vaults already on this Mac stay as they are. One vault is open at a time.")
                    .foregroundStyle(.secondary)
            }
            cancelAdding
            HStack(spacing: 4) {
                Text("Only need files back from a backup?").foregroundStyle(.secondary)
                Button("Restore from Backup…") {
                    model.backups.showRestore = true
                    NSApp.activate(ignoringOtherApps: true)
                    openWindow(id: "backups")
                }
                .buttonStyle(.link)
            }
            .padding(.top, 6)
        }
    }

    func choice(_ title: String, _ symbol: String, _ text: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            VStack(alignment: .leading, spacing: 8) {
                Image(systemName: symbol).font(.title)
                Text(title).font(.headline)
                Text(text).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            .frame(width: 240, height: 140, alignment: .topLeading)
            .padding(14)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .background(RoundedRectangle(cornerRadius: 12).fill(.quaternary.opacity(0.5)))
    }

    var passphraseFields: some View {
        VStack(alignment: .leading, spacing: 8) {
            SecureField("Passphrase for this Mac", text: $passphrase).textFieldStyle(.roundedBorder)
            SecureField("Type it again", text: $confirmPassphrase).textFieldStyle(.roundedBorder)
            Text("The passphrase unlocks the vault on this Mac only. It never leaves this Mac and is not stored on Drive.")
                .font(.caption).foregroundStyle(.secondary)
            PassphraseChecklist(passphrase: passphrase, confirm: confirmPassphrase)
        }
        .frame(maxWidth: 420)
    }

    var createStep: some View {
        Page(title: "Create a New Vault",
             subtitle: "Choose a passphrase. Next you'll see your recovery kit: the only way to open the vault on another Mac.",
             showsSignIn: true) {
            VaultNameField(name: $vaultName).frame(maxWidth: 420)
            passphraseFields
            HStack {
                Button("Back") { step = .choose }
                Button("Create Vault") { Task { await create() } }
                    .buttonStyle(.borderedProminent)
                    .disabled(working || vaultName.count > VaultEntry.maxName
                        || passphraseProblem(passphrase, confirm: confirmPassphrase) != nil)
                if working { ProgressView().controlSize(.small) }
            }
        }
    }

    func create() async {
        working = true
        defer { working = false }
        do {
            kit = try await model.createVault(backend: backend, name: vaultName, passphrase: passphrase)
            wroteDown = false
            step = .kit
        } catch {
            model.show(error)
        }
    }

    var recoverWords: [String] { RecoveryKit.cleanWords(wordsText) }

    var recoverStep: some View {
        Page(title: forgotten == nil ? "Recover with Your Recovery Kit" : "Set a New Passphrase",
             subtitle: forgotten.map {
                 "Type or paste the 24 words of the recovery kit for “\($0.title)”. Your files stay as they are, and so do Finder changes that were not uploaded yet."
             } ?? "Type or paste your 24 words. LockTight finds your vault from the words alone.",
             showsSignIn: backend == "drive") {
            TextEditor(text: $wordsText)
                .font(.body.monospaced())
                .frame(maxWidth: 520, minHeight: 90, maxHeight: 120)
                .overlay(RoundedRectangle(cornerRadius: 6).stroke(.quaternary))
            HStack {
                Text("\(recoverWords.count) of 24 words").font(.caption)
                    .foregroundStyle(recoverWords.count == 24 ? .green : .secondary)
                if let importedKit {
                    Text("· read from \(importedKit.lastPathComponent)").font(.caption).foregroundStyle(.secondary)
                }
                Spacer()
                Button("Import Text File…") { importKit() }
            }
            .frame(maxWidth: 520)
            passphraseFields
            HStack {
                if forgotten == nil {
                    Button("Back") { step = .choose }
                } else {
                    Button("Cancel") { model.forgotten = nil }
                        .keyboardShortcut(.cancelAction)
                        .disabled(working)
                }
                Button(forgotten == nil ? "Recover" : "Set New Passphrase") { Task { await recover() } }
                    .buttonStyle(.borderedProminent)
                    .disabled(working || recoverWords.count != 24
                        || passphraseProblem(passphrase, confirm: confirmPassphrase) != nil)
                if working { ProgressView().controlSize(.small) }
            }
            if let v = forgotten {
                Button("Vault's Files Gone for Good?") { removing = true }
                    .buttonStyle(.link)
                    .disabled(working)
                    .sheet(isPresented: $removing) { RemoveVaultSheet(vault: v, shown: $removing) }
            }
        }
    }

    func recover() async {
        working = true
        defer { working = false }
        do {
            try await model.recoverVault(backend: backend, words: recoverWords, passphrase: passphrase)
            wordsText = ""
            let p = passphrase
            passphrase = ""
            confirmPassphrase = ""
            if let id = model.settings.selectedVault {
                let other = forgotten.flatMap { $0.id == id ? nil : $0.title }
                await model.finishSetup(vaultId: id, passphrase: p)
                if let other {
                    model.show("These words belong to another vault. It has the new passphrase now and is open. The passphrase of “\(other)” is the same as before.", error: false)
                }
            }
        } catch {
            model.show(error)
        }
    }

    // MARK: Recovery kit

    func kitStep(_ k: InitReply) -> some View {
        Page(title: "Your Recovery Kit",
             subtitle: "These 24 words are the only way to open your vault on a new Mac. Anyone who has them can open it too. LockTight will not show them again.") {
            HStack(alignment: .top, spacing: 24) {
                RecoveryWordsGrid(words: k.wordList)
                VStack(spacing: 8) {
                    if let qr = RecoveryKit.qrImage(k.words) {
                        Image(decorative: qr, scale: 2).interpolation(.none)
                            .resizable().frame(width: 150, height: 150)
                    }
                    Text("The same words as a QR code").font(.caption).foregroundStyle(.secondary)
                }
            }
            Text("Printing sends the words through macOS's printing system, and a text file stays on this Mac until you move it. Writing them by hand avoids both.")
                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            if let savedKit {
                Card(tint: .sky) {
                    HStack(alignment: .top) {
                        Label(savedKitAdvice(savedKit), systemImage: "doc.text")
                            .fixedSize(horizontal: false, vertical: true)
                        Spacer()
                        Button("Show in Finder") { NSWorkspace.shared.activateFileViewerSelecting([savedKit]) }
                    }
                    .padding(4)
                }
                .frame(maxWidth: 640)
            }
            Toggle("I've written down, printed or saved these 24 words and will keep them somewhere safe",
                   isOn: $wroteDown)
            HStack {
                Button("Print…") { printKit(k) }
                Button("Save as Text File…") { saveKit(k) }
                    .disabled(k.kitText == nil)
                if forOpenVault {
                    Button("Not Now") { model.resumedSetup = nil }
                        .help("Your earlier words go on working. The vault still takes no files.")
                }
                Spacer()
                Button("Continue") {
                    positions = RecoveryKit.confirmationPositions()
                    answers = ["", "", ""]
                    step = .confirm
                }
                .buttonStyle(.borderedProminent)
                .disabled(!wroteDown)
            }
            .frame(maxWidth: 640)
        }
    }

    func confirmStep(_ k: InitReply) -> some View {
        Page(title: "Check Your Recovery Kit",
             subtitle: "Type these words from your recovery kit to make sure it's complete. Your vault takes files after this.") {
            ForEach(0..<positions.count, id: \.self) { i in
                HStack {
                    Text("Word #\(positions[i] + 1)").frame(width: 80, alignment: .leading)
                    TextField("", text: $answers[i]).textFieldStyle(.roundedBorder).frame(width: 200)
                }
            }
            HStack {
                Button("Show the Words Again") { step = .kit }
                    .disabled(working)
                Button("Finish") { Task { await finish(k) } }
                    .buttonStyle(.borderedProminent)
                    .disabled(working
                        || !RecoveryKit.confirm(words: k.wordList, positions: positions, answers: answers))
                if working {
                    ProgressView().controlSize(.small)
                    Text("Checking that these words open your vault…").foregroundStyle(.secondary)
                }
            }
        }
    }

    func finish(_ k: InitReply) async {
        working = true
        defer { working = false }
        let p = passphrase
        let confirmed: KitConfirmation
        do {
            if forOpenVault {
                let r = try await model.confirmWords(k.words)
                model.resumedSetup = nil
                model.show(r, "Your new recovery words work. The vault takes files now.")
                return
            }
            confirmed = try await model.confirmKit(k, passphrase: p)
        } catch {
            model.show(error)
            return
        }
        passphrase = ""
        confirmPassphrase = ""
        kit = nil
        await model.finishSetup(vaultId: k.vaultId, passphrase: p)
        // A new vault has no earlier words, one whose setup was cut off may have.
        if confirmed.aboutEarlierWords != nil, model.banner == nil {
            model.show(confirmed, "Your new recovery words work.")
        }
    }

    /// Save the recovery kit as a text file the user picks (a USB drive is best): readable only
    /// by this user and left out of Time Machine. Warns before saving into a cloud-synced folder.
    func saveKit(_ k: InitReply) {
        guard let text = k.kitText else { return }
        let panel = NSSavePanel()
        panel.title = "Save Recovery Kit"
        panel.message = "A USB drive is best. Don't save it in iCloud Drive, Google Drive or Dropbox."
        panel.nameFieldStringValue = "LockTight Recovery Kit.txt"
        panel.allowedContentTypes = [.plainText]
        panel.canCreateDirectories = true
        panel.directoryURL = FileManager.default.urls(for: .downloadsDirectory, in: .userDomainMask).first
        guard panel.runModal() == .OK, let url = panel.url else { return }
        if let service = SyncedFolder.service(for: url.deletingLastPathComponent()) {
            let alert = NSAlert()
            alert.alertStyle = .warning
            alert.messageText = "This folder syncs to \(service)"
            alert.informativeText = "The recovery kit would be uploaded there. Anyone who gets into that account and your Google Drive could open your vault."
            alert.addButton(withTitle: "Cancel")
            alert.addButton(withTitle: "Save Anyway")
            guard alert.runModal() == .alertSecondButtonReturn else { return }
        }
        do {
            // The panel has already asked before replacing a file of that name.
            try RecoveryKit.save(text, to: url)
            savedKit = url
        } catch {
            model.show("Couldn't save the recovery kit: \(error.localizedDescription)", error: true)
        }
    }

    func savedKitAdvice(_ url: URL) -> String {
        let parts = url.standardizedFileURL.pathComponents
        if parts.count > 2, parts[1] == "Volumes" {
            return "Saved to \(url.lastPathComponent) on the drive \"\(parts[2])\". Keep that drive somewhere safe, away from this Mac."
        }
        return "Saved to \(url.path). Move it to a USB drive, or print it and delete it: a copy left on this Mac is lost with the Mac, and anyone who gets into the Mac can read it."
    }

    /// Fill the recovery words from a kit text file.
    func importKit() {
        do {
            guard let kit = try pickKitFile() else { return }
            wordsText = kit.words.joined(separator: " ")
            importedKit = kit.url
        } catch {
            model.show(error)
        }
    }

    func printKit(_ k: InitReply) {
        let info = NSPrintInfo.shared.copy() as! NSPrintInfo
        info.horizontalPagination = .fit
        info.verticalPagination = .fit
        info.isHorizontallyCentered = true
        let size = info.paperSize
        let host = NSHostingView(rootView: RecoveryKitPage(kit: k).frame(width: size.width - 72,
                                                                        height: size.height - 72))
        host.frame = NSRect(x: 0, y: 0, width: size.width - 72, height: size.height - 72)
        let op = NSPrintOperation(view: host, printInfo: info)
        op.jobTitle = "LockTight Recovery Kit"
        op.run()
    }
}

struct RecoveryWordsGrid: View {
    let words: [String]
    var columnWidth: CGFloat = 130

    var body: some View {
        let cols = Array(repeating: GridItem(.fixed(columnWidth), alignment: .leading), count: 3)
        LazyVGrid(columns: cols, alignment: .leading, spacing: 8) {
            ForEach(Array(words.enumerated()), id: \.offset) { i, w in
                HStack(spacing: 6) {
                    Text("\(i + 1).").foregroundStyle(.secondary).monospacedDigit()
                        .frame(width: 26, alignment: .trailing)
                    Text(w).font(.body.monospaced().weight(.medium))
                }
            }
        }
        .textSelection(.disabled)
    }
}

/// The printed recovery kit (one page).
struct RecoveryKitPage: View {
    let kit: InitReply

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            Text("LockTight Recovery Kit").font(.system(size: 26, weight: .bold))
            Text("Created \(Date().formatted(date: .long, time: .omitted)) · vault \(kit.vaultId.prefix(8))")
                .foregroundStyle(.secondary)
            Text("These 24 words open your LockTight vault on any Mac. Keep this page somewhere safe and private. Anyone who has these words can read your files.")
                .fixedSize(horizontal: false, vertical: true)
            RecoveryWordsGrid(words: kit.wordList, columnWidth: 140)
            HStack(alignment: .top, spacing: 20) {
                VStack(alignment: .leading, spacing: 6) {
                    Text("To recover on a new Mac").font(.headline)
                    Text("1. Install LockTight and connect your Google Drive.")
                    Text("2. Choose “Recover with My Recovery Kit”.")
                    Text("3. Type these 24 words and choose a passphrase for that Mac.")
                }
                .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 0)
                if let qr = RecoveryKit.qrImage(kit.words) {
                    Image(decorative: qr, scale: 2).interpolation(.none).resizable()
                        .frame(width: 120, height: 120)
                }
            }
            Spacer(minLength: 0)
        }
        .padding(8)
        .foregroundStyle(.black)
        .background(.white)
    }
}
