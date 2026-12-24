#if DEBUG
import AppKit
import LockTightKit
import SwiftUI

extension SelfTest {
    struct Stop: Error {}

    /// One thing that the person does or sees. If it fails, what is shown instead is printed, and
    /// the rest makes no sense any more.
    static func step(_ h: Hands, _ what: String, _ ok: Bool) throws {
        check(ok, what)
        if !ok {
            print(h.dump().split(separator: "\n").map { "      \($0)" }.joined(separator: "\n"))
            throw Stop()
        }
    }

    static func press(_ h: Hands, _ label: String, nth: Int = 0, within secs: Double = 10) async throws {
        try step(h, "pressed \(label)", await h.press(label, nth: nth, within: secs))
    }

    static func see(_ h: Hands, _ text: String, within secs: Double = 20) async throws {
        try step(h, "shown: \(text)", await h.shows(text, within: secs))
    }

    static func open(_ h: Hands, _ page: String) async throws {
        try step(h, "opened \(page)", await h.choose(page))
    }

    static func type(_ h: Hands, _ text: String, _ field: Int = 0, as what: String) async throws {
        try step(h, "typed \(what)", await h.type(text, field: field))
    }

    /// The command line tool next to the app, on the same (locked) vault. `home`: as another Mac.
    static func tool(_ passphrase: String, _ args: [String], home: URL? = nil) async -> Bool {
        guard let bin = CLI.locate() else { return false }
        let p = Process()
        (p.executableURL, p.arguments) = (bin, ["--stdin-secrets"] + args)
        if let home { p.environment = ProcessInfo.processInfo.environment.merging(["LOCKTIGHT_HOME": home.path]) { $1 } }
        let input = Pipe()
        (p.standardInput, p.standardOutput, p.standardError) = (input, FileHandle.nullDevice, FileHandle.nullDevice)
        guard (try? p.run()) != nil else { return false }
        input.fileHandleForWriting.write(Data("PASSPHRASE=\(passphrase)\nNEW_PASSPHRASE=\(passphrase)\n\n".utf8))
        try? input.fileHandleForWriting.close()
        while p.isRunning { try? await Task.sleep(nanoseconds: 50_000_000) }
        return p.terminationStatus == 0
    }

    static func jobEnds(_ h: Hands, _ model: AppModel, _ what: String) async throws {
        _ = await wait("a job to start", timeout: 3) { model.jobRunning || model.status?.lastJob != nil }
        _ = await wait(what, timeout: 90) { !model.jobRunning }
        await model.poll()
        let last = model.status?.lastJob
        try step(h, last?.ok == true ? what : "\(what): \(last?.message ?? "no job")", last?.ok == true)
    }

    /// `LOCKTIGHT_SELFTEST=gui`: what a person does in the app, with the real windows. The story in
    /// `$LOCKTIGHT_GUITEST_STORY`; `$LOCKTIGHT_GUITEST` is an empty folder for all that it needs.
    static func guiSteps(passphrase: String) async -> Bool {
        let env = ProcessInfo.processInfo.environment
        guard let dir = env["LOCKTIGHT_GUITEST"], let name = env["LOCKTIGHT_GUITEST_STORY"] else { return false }
        let suite = "locktight-guitest-\(getpid())"
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }
        let model = AppModel(settings: AppSettings(defaults: defaults))
        model.settings.autoUploadEnabled = false
        Hands.answerFileDialogs()
        let t = URL(fileURLWithPath: dir).resolvingSymlinksInPath()
        do {
            switch name {
            case "vault": try await vaultStory(model, t, passphrase)
            case "macs": try await macsStory(model, t, passphrase)
            case "unsent": try await unsentStory(model, t, passphrase)
            case "backup": try await backupStory(model, t)
            case "cut": try await cutStory(model, t, passphrase)
            default: check(false, "there is a story \(name)")
            }
        } catch {
            if !(error is Stop) { check(false, "\(error)") }
        }
        await model.lockNow()
        return failures == 0
    }

    static func folder(_ t: URL, _ n: String) -> URL {
        let u = t.appendingPathComponent(n)
        try? FileManager.default.createDirectory(at: u, withIntermediateDirectories: true)
        return u
    }

    static func write(_ u: URL, _ size: Int) {
        var d = Data(count: size)
        _ = d.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, size, $0.baseAddress!) }
        try? d.write(to: u)
    }

    static func mainWindow(_ model: AppModel) -> Hands {
        Hands("LockTight", MainWindow().environment(model), size: NSSize(width: 900, height: 620))
    }

    static func unlock(_ h: Hands, _ passphrase: String) async throws {
        try await type(h, passphrase, as: "the passphrase")
        try await press(h, "Unlock")
        try await see(h, "What Google Sees", within: 60)
    }

    static func lock(_ h: Hands) async throws {
        try await press(h, "Lock")
        try await see(h, "LockTight is locked", within: 30)
    }

    /// A small vault that "another Mac" made, or this one if `home` is nil.
    static func makeVault(_ t: URL, _ drive: URL, _ passphrase: String, home: URL? = nil) async -> Bool {
        await tool(passphrase, ["init", "--backend", "local:\(drive.path)", "--blob-size", "4MiB", "--kdf-memory-mib", "8",
                                "--parity", "4+1", "--save-kit", t.appendingPathComponent("kit.txt").path], home: home)
    }

    /// Two Macs: recover the vault on this one, take over writing, and get a lost file list back.
    static func macsStory(_ model: AppModel, _ t: URL, _ passphrase: String) async throws {
        let files = FileManager.default
        let drive = folder(t, "drive"), other = folder(t, "other-mac"), src = folder(t, "src")
        for n in ["one", "two", "three", "four"] { write(src.appendingPathComponent("\(n).bin"), 700_000) }
        func put(_ n: String) -> [String] { ["put", src.appendingPathComponent(n).path, "-y"] }
        await model.start()
        let main = mainWindow(model)
        try step(main, "another Mac made a vault", await makeVault(t, drive, passphrase, home: other))
        try step(main, "and put a file into it", await tool(passphrase, put("one.bin"), home: other))

        print("== Recover on this Mac")
        Hands.picks = [drive]
        try await press(main, "Testing without Google Drive")
        try await press(main, "Use a Folder…")
        try await press(main, "Recover with My Recovery Kit")
        try await type(main, "abandon ability able", 0, as: "three words")
        try await see(main, "3 of 24 words")
        Hands.picks = [t.appendingPathComponent("kit.txt")]
        try await press(main, "Import Text File…")
        try await see(main, "24 of 24 words")
        try await type(main, passphrase, 1, as: "a passphrase")
        try await type(main, passphrase, 2, as: "it again")
        try await press(main, "Recover")
        try await see(main, "This Mac can only read this vault", within: 60)

        print("== Another Mac's changes, and taking over")
        let before = model.status?.vaultVersion ?? 0
        try step(main, "the other Mac puts one more file", await tool(passphrase, put("two.bin"), home: other))
        try await press(main, "Check for Changes from Other Macs")
        _ = await wait("the newer version") { (model.status?.vaultVersion ?? 0) > before }
        try await press(main, "Make This Mac the Writer…")
        try step(main, "it waits for the promise", !(await main.press("Make This Mac the Writer", within: 2)))
        try await press(main, "LockTight has stopped on the Mac that writes now", within: 20)
        try await press(main, "Make This Mac the Writer")
        _ = await wait("this Mac to be the writer", timeout: 30) { model.status?.readOnly == false && !model.jobRunning }
        try step(main, "the other Mac is refused now", !(await tool(passphrase, put("three.bin"), home: other)))

        print("== Drive loses the newest file list")
        try await open(main, "Upload")
        Hands.picks = [src.appendingPathComponent("three.bin")]
        try await press(main, "Choose…")
        try await see(main, "three.bin")
        let store = drive.appendingPathComponent("LockTight")
        let old = Set(try files.contentsOfDirectory(atPath: store.path))
        try await press(main, "Upload")
        try await jobEnds(main, model, "the upload ends")
        try await lock(main)
        // A file list is padded to 1 MiB, and a blob to 4 MiB here.
        let new = try files.contentsOfDirectory(atPath: store.path).filter { !old.contains($0) }
        for n in new {
            let u = store.appendingPathComponent(n)
            if try u.resourceValues(forKeys: [.fileSizeKey]).fileSize == 1 << 20 {
                try files.moveItem(at: u, to: folder(t, "lost").appendingPathComponent(n))
            }
        }
        try step(main, "Drive lost one file", files.contentsOfDirectory(atPath: folder(t, "lost").path).count == 1)
        try await type(main, passphrase, as: "the passphrase")
        try await press(main, "Unlock")
        try await see(main, "Drive lost the newest file list", within: 60)
        try await press(main, "Restore File List…")
        try await type(main, passphrase, as: "the passphrase")
        try await press(main, "Check This Mac's Copy")
        try await press(main, "Put This Mac's Copy Back", within: 60)
        try await see(main, "The file list is back on Drive", within: 60)
        try await unlock(main, passphrase)
        try await open(main, "Check & Repair")
        try await press(main, "Full Check…")
        try await press(main, "Start Check")
        try await see(main, "Everything checked is intact: 3 files", within: 60)
    }

    /// Finder changes that were never uploaded: discard them, and what Delete Vault does about them.
    static func unsentStory(_ model: AppModel, _ t: URL, _ passphrase: String) async throws {
        let files = FileManager.default
        let drive = folder(t, "drive")
        let made = await makeVault(t, drive, passphrase)
        let staged = await tool(passphrase, ["test-stage", "one.bin", "--size", "300KiB"])
        await model.start()
        let main = mainWindow(model)
        try step(main, "a vault with one unsent file", made && staged)

        print("== Settings")
        let security = Hands("Security", SecuritySettings().environment(model), size: NSSize(width: 520, height: 320))
        if let why = model.touchIDUnavailable {
            try await see(security, why)
            try step(security, "Touch ID cannot be turned on then", !(await security.press("Unlock with Touch ID", within: 1)))
        } else {
            try await press(security, "Unlock with Touch ID")
            try await press(security, "Cancel")
            try step(security, "Touch ID stays off", !model.touchIDEnabled)
        }
        security.window.orderOut(nil)

        print("== Discard")
        try await unlock(main, passphrase)
        let menu = Hands("Menu", MenuContent().environment(model), size: NSSize(width: 340, height: 500))
        try await see(menu, "Upload 1 Change…")
        try await open(main, "Upload")
        try await see(main, "Upload or discard your 1 Finder change first")
        try await open(main, "Finder Changes")
        try await see(main, "one.bin")
        try await press(main, "Discard All…")
        try await press(main, "Cancel")
        try await see(main, "one.bin")
        try await press(main, "Discard All…")
        try await see(main, "Discard all Finder changes?")
        try await press(main, "Discard")
        try await see(main, "No changes to upload")
        try await press(main, "Turn On…")
        try await press(main, "Upload Finder changes automatically")
        try step(main, "automatic uploads are on", model.settings.autoUploadEnabled)
        try await see(main, "Schedule…")
        try await press(main, "Upload Finder changes automatically")
        try step(main, "and off again", !model.settings.autoUploadEnabled)
        try await lock(main)

        print("== Delete a vault with an unsent file")
        try step(main, "a new unsent file", await tool(passphrase, ["test-stage", "two.bin", "--size", "300KiB"]))
        try await unlock(main, passphrase)
        let id = model.vault?.shortId ?? ""
        func delete() async throws {
            try await open(main, "Account & Security")
            try await press(main, "Delete Vault…")
            try await type(main, id, 0, as: "the vault's ID")
            try await type(main, passphrase, 1, as: "the passphrase")
            try await press(main, "Delete Vault")
            try await see(main, "Some changes are only on this Mac", within: 60)
            try await see(main, "two.bin")
        }
        try await delete()
        try await press(main, "Cancel")
        try await see(main, "LockTight is locked", within: 30)
        try await unlock(main, passphrase)
        try await delete()
        let saved = t.appendingPathComponent("saved")
        Hands.picks = [saved]
        try await press(main, "Save to a Folder, Then Delete…")
        try await see(main, "Connect Google Drive", within: 60)
        let size = try files.attributesOfItem(atPath: saved.appendingPathComponent("two.bin").path)[.size] as? Int
        try step(main, "the unsent file was saved first", size == 300 * 1024)
        let left = try files.contentsOfDirectory(atPath: drive.appendingPathComponent("LockTight").path).filter { !$0.hasPrefix(".") }
        try step(main, "and the vault is gone", left.isEmpty)
    }

    /// Uploads that are paused, stopped, and cut off because the vault's process dies.
    static func cutStory(_ model: AppModel, _ t: URL, _ passphrase: String) async throws {
        let drive = folder(t, "drive"), src = folder(t, "src")
        for i in 0..<3 { write(src.appendingPathComponent("big\(i).bin"), 250_000_000) }
        let made = await makeVault(t, drive, passphrase)
        await model.start()
        let main = mainWindow(model)
        try step(main, "a vault", made)
        try await unlock(main, passphrase)
        func begin(_ i: Int) async throws {
            Hands.picks = [src.appendingPathComponent("big\(i).bin")]
            try await open(main, "Upload")
            try await press(main, "Choose…", within: 20)
            try await see(main, "big\(i).bin")
            try await press(main, "Upload")
        }

        print("== Pause and resume")
        try await begin(0)
        try await press(main, "Pause")
        _ = await wait("the pause", timeout: 20) { model.job?.transferState == .paused }
        await model.poll()
        let at = model.job?.bytesUploaded
        try? await Task.sleep(nanoseconds: 2_000_000_000)
        await model.poll()
        try step(main, "nothing is sent during the pause (\(at ?? 0) bytes so far)", at != nil && model.job?.bytesUploaded == at)
        try await press(main, "Resume")
        try await jobEnds(main, model, "the upload ends")

        print("== Stop")
        try await begin(1)
        try await press(main, "Stop…")
        try await press(main, "Keep Going")
        try await press(main, "Stop…")
        try await press(main, "Stop")
        _ = await wait("the stop", timeout: 30) { !model.jobRunning }
        let after = model.status?.vaultVersion
        try step(main, "the vault stays as it was", after != nil && model.status?.pending?.isEmpty != false)

        print("== The vault's process dies during an upload")
        try await begin(1)
        _ = await wait("the upload to be under way", timeout: 20) { model.jobRunning }
        let pid = model.daemon?.pid ?? 0
        try step(main, "it was killed", pid > 0 && kill(pid, SIGKILL) == 0)
        try await see(main, "LockTight is locked", within: 60)
        try await see(main, "The vault's process ended unexpectedly")
        try await see(main, "This did not finish: Uploading files")
        try await unlock(main, passphrase)
        try await begin(2)
        try await jobEnds(main, model, "the next upload ends")
        try await open(main, "Check & Repair")
        try await press(main, "Full Check…")
        try await press(main, "Start Check")
        try await see(main, "Everything checked is intact", within: 60)
    }

    /// Backups, without any vault: key file, two versions, restore, stop.
    static func backupStory(_ model: AppModel, _ t: URL) async throws {
        let files = FileManager.default
        let src = folder(t, "src/Papers"), disk = folder(t, "disk"), keys = folder(t, "keys"), usb = folder(t, "usb")
        for n in ["a", "b", "c"] { write(src.appendingPathComponent("\(n).bin"), 300_000) }
        await model.start()
        let main = Hands("Backups", BackupsWindow().environment(model), size: NSSize(width: 760, height: 720))

        print("== Set up")
        try await press(main, "Remove") // Documents, which it offers first
        Hands.picks = [src]
        try await press(main, "Add Folder…")
        try step(main, "only the test's folder is chosen",
                 main.dump().components(separatedBy: "\n").filter { $0.hasPrefix("AXStaticText: /") && !$0.contains("Downloads") }
                     == ["AXStaticText: \(src.path)"])
        try await press(main, "A folder on a disk")
        Hands.picks = [disk]
        try await press(main, "Choose…")
        Hands.picks = [keys]
        try await press(main, "Change…")
        try await see(main, keys.path)
        try await press(main, "Set Up Backup")
        try await see(main, "Before the first backup: put the key file somewhere safe", within: 60)
        try step(main, "no backup before the key file is checked", !(await main.press("Back Up Now", within: 1)))
        let made = try files.contentsOfDirectory(atPath: keys.path).filter { !$0.hasPrefix(".") }
        try step(main, "one key file was saved", made.count == 1)
        let wrong = usb.appendingPathComponent("wrong.txt"), key = usb.appendingPathComponent(made[0])
        try Data("not a key file".utf8).write(to: wrong)
        Hands.picks = [wrong]
        try await press(main, "Verify Key File…")
        try await see(main, "Before the first backup: put the key file somewhere safe")
        try files.moveItem(at: keys.appendingPathComponent(made[0]), to: key)
        Hands.picks = [key]
        try await press(main, "Verify Key File…", within: 30)
        try await see(main, "Key file checked", within: 30)

        print("== Two versions")
        func run(_ versions: Int) async throws {
            try await press(main, "Back Up Now")
            _ = await wait("version \(versions)") { !model.backups.running && model.backups.status?.versions.count == versions }
            try step(main, "the backup finished: \(model.backups.lastReport?.summary ?? "no report")",
                     model.backups.status?.lastRun?.ok == true)
        }
        try await run(1)
        let first = try Data(contentsOf: src.appendingPathComponent("a.bin"))
        write(src.appendingPathComponent("a.bin"), 200_000)
        try await run(2)
        try await press(main, "Keep This Version")
        try await see(main, "Kept")

        print("== Restore the older version")
        let out = folder(t, "restored")
        try await press(main, "Restore Files…")
        try await see(main, "Restore from a backup")
        try await press(main, "Choose…")
        try await press(main, "Show Versions")
        try await see(main, "Version 1", within: 60)
        try await press(main, "Version 1")
        Hands.picks = [out]
        try await press(main, "Change…")
        try await see(main, out.path)
        try await press(main, "Restore", within: 5)
        try await see(main, "Restored 3 file(s)", within: 60)
        try await press(main, "Done")
        let back = files.enumerator(at: out, includingPropertiesForKeys: nil)?.compactMap { $0 as? URL }
            .first { $0.lastPathComponent == "a.bin" }
        try step(main, "the older a.bin is back", back.flatMap { try? Data(contentsOf: $0) } == first)
    }

    /// From the first start to deleting the vault.
    static func vaultStory(_ model: AppModel, _ t: URL, _ passphrase: String) async throws {
        let files = FileManager.default
        await model.start()
        let drive = folder(t, "drive")
        let main = mainWindow(model)

        print("== First start: a new vault")
        Hands.picks = [drive]
        try await press(main, "Testing without Google Drive")
        try await press(main, "Use a Folder…")
        try await press(main, "Create a New Vault")
        try await type(main, "GUI test", 0, as: "a name")
        try await type(main, "short", 1, as: "a passphrase that is too weak")
        try await type(main, "short", 2, as: "it again")
        try step(main, "Create Vault cannot be pressed", !(await main.press("Create Vault", within: 1)))
        try await type(main, passphrase, 1, as: "a good one")
        try await type(main, passphrase, 2, as: "it again")
        try await press(main, "Create Vault")
        try await see(main, "Your Recovery Kit", within: 60)
        try step(main, "Continue waits for the kit", !(await main.press("Continue", within: 1)))
        let kit = t.appendingPathComponent("kit.txt")
        Hands.picks = [kit]
        try await press(main, "Save as Text File…")
        let words = try RecoveryKit.wordsFromKitText(String(contentsOf: kit, encoding: .utf8))
        try step(main, "the text file has 24 words", words.count == 24)
        try await press(main, "I've written down")
        try await press(main, "Continue")
        let asked = main.dump().components(separatedBy: "Word #").dropFirst().compactMap { Int($0.prefix(while: \.isNumber)) }
        try step(main, "three words are asked for", asked.count == 3)
        for (i, n) in asked.enumerated() { try await type(main, i == 1 ? "wrong" : words[n - 1], i, as: "word \(n)") }
        try step(main, "Finish waits for the right words", !(await main.press("Finish", within: 1)))
        try await type(main, words[asked[1] - 1], 1, as: "the right word")
        try await press(main, "Finish")
        try await see(main, "What Google Sees", within: 60)

        print("== Upload")
        let src = folder(t, "src/Papers")
        for i in 0..<4 { write(src.appendingPathComponent("p\(i).bin"), 700_000) }
        Hands.picks = [src]
        try await open(main, "Upload")
        try await press(main, "Choose…")
        try await see(main, "p3.bin")
        try await press(main, "Upload")
        try await jobEnds(main, model, "the upload ends")
        write(src.appendingPathComponent("p0.bin"), 500_000)
        try await press(main, "Choose…")
        try await see(main, "p0.bin")
        try await press(main, "Cancel")
        try await see(main, "Drop files or folders here")

        print("== Pages")
        for (page, own) in [("Overview", "Open in Finder"), ("Finder Changes", "No changes to upload"),
                            ("Offline Files", "Make Available Offline…"), ("Internet Speed", "Slow Internet"),
                            ("Recently Deleted", "Nothing to restore"), ("Check & Repair", "Full Check…"),
                            ("Clean Up", "Preview Clean Up…"), ("Backups", "Set Up Backup"),
                            ("Account & Security", "Change Passphrase…"), ("What Google Sees", "file list")] {
            try await open(main, page)
            try await see(main, own)
        }
        try await open(main, "Internet Speed")
        try await press(main, "Fast.")
        try await see(main, "Right now: Fast, 16 downloads")
        try await press(main, "Normal.")
        try await see(main, "Right now: Normal")

        print("== Check, damage and repair")
        try await open(main, "Check & Repair")
        try await press(main, "Full Check…")
        try await press(main, "Start Check")
        try await see(main, "Everything checked is intact", within: 60)
        // Damage one of the vault's blobs on "Drive".
        let store = drive.appendingPathComponent("LockTight")
        let blob = try files.contentsOfDirectory(at: store, includingPropertiesForKeys: [.fileSizeKey]).filter {
            (try? $0.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0 >= 4 << 20
        }.first
        if let blob, let h = try? FileHandle(forUpdating: blob) {
            try h.seek(toOffset: 700_000)
            try h.write(contentsOf: Data(repeating: 7, count: 64))
            try h.close()
        }
        try step(main, "a blob was damaged for the test", blob != nil)
        try await press(main, "Full Check…")
        try await press(main, "Start")
        try await see(main, "Problems found", within: 60)
        try await press(main, "Repair…")
        try await press(main, "Repair", within: 30)
        try await jobEnds(main, model, "the repair ends")
        try await press(main, "Full Check…")
        try await press(main, "Start")
        try await see(main, "Everything checked is intact", within: 60)

        print("== Settings and the menu bar window")
        let menu = Hands("Menu", MenuContent().environment(model), size: NSSize(width: 340, height: 500))
        try await see(menu, "Quit LockTight")
        let settings = Hands("Settings", SettingsView().environment(model), size: NSSize(width: 560, height: 560))
        try await see(settings, "When the Mac goes to sleep")
        settings.window.orderOut(nil)
        try await press(menu, "Lock")
        try await see(main, "LockTight is locked", within: 30)
        menu.window.orderOut(nil)

        print("== What happened in Finder")
        for a in [["rm", "/Papers/p1.bin", "-y"], ["rm", "/Papers/p2.bin", "-y"],
                  ["test-stage", "from finder.bin", "--size", "300KiB"]] {
            try step(main, "done outside the app: \(a[0]) \(a[1])", await tool(passphrase, a))
        }
        try await type(main, passphrase + "x", as: "a wrong passphrase")
        try await press(main, "Unlock")
        try await see(main, "wrong passphrase", within: 60)
        try await unlock(main, passphrase)
        try await open(main, "Finder Changes")
        try await see(main, "from finder.bin")
        try await press(main, "Upload These Changes")
        try await jobEnds(main, model, "the Finder change is uploaded")
        try await see(main, "No changes to upload")

        print("== Restore and clean up")
        try await open(main, "Recently Deleted")
        try await see(main, "p1.bin")
        try await press(main, "Restore")
        _ = await wait("one item to be restored") { !main.dump().contains("p1.bin") || !main.dump().contains("p2.bin") }
        try await open(main, "Clean Up")
        try await press(main, "Preview Clean Up…")
        try await see(main, "1 deleted item will be removed for good")
        try await press(main, "Clean Up")
        try await see(main, "Remove deleted files for good?")
        try await press(main, "Clean Up")
        try await jobEnds(main, model, "the clean-up ends")
        try await open(main, "Recently Deleted")
        try await see(main, "Nothing to restore")

        print("== Passphrase")
        try await open(main, "Account & Security")
        let newPass = "New-" + passphrase
        try await press(main, "Change Passphrase…")
        try await type(main, passphrase, 1, as: "the current passphrase")
        try await type(main, newPass, 2, as: "a new one")
        try await type(main, newPass, 3, as: "it again")
        try await press(main, "Change Passphrase")
        try await see(main, "Change Passphrase…", within: 60)
        try await lock(main)
        try await type(main, passphrase, as: "the old passphrase")
        try await press(main, "Unlock")
        try await see(main, "wrong passphrase", within: 60)
        try await unlock(main, newPass)

        print("== Delete the vault")
        try await open(main, "Account & Security")
        try await press(main, "Delete Vault…")
        try await see(main, "Delete this vault?")
        try step(main, "it waits for the vault's ID", !(await main.press("Delete Vault", within: 1)))
        try await type(main, model.vault?.shortId ?? "", 0, as: "the vault's ID")
        try await type(main, newPass, 1, as: "the passphrase")
        try await press(main, "Delete Vault")
        try await see(main, "Connect Google Drive", within: 60)
        let left = try files.contentsOfDirectory(atPath: store.path).filter { !$0.hasPrefix(".") }
        try step(main, "nothing of the vault is left in the folder", left.isEmpty)
    }
}
#endif
