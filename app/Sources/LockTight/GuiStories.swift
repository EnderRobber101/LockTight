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

    static func pick(_ h: Hands, _ item: String) async throws {
        try step(h, "chose \(item)", await h.pick(item))
    }

    static func open(_ h: Hands, _ page: String) async throws {
        try step(h, "opened \(page)", await h.choose(page))
    }

    static func type(_ h: Hands, _ text: String, _ field: Int = 0, as what: String) async throws {
        try step(h, "typed \(what)", await h.type(text, field: field))
    }

    /// The command line tool next to the app, on the same (locked) vault. `home`: as another Mac.
    static func tool(_ passphrase: String, _ args: [String], home: URL? = nil, more: [String: String] = [:]) async -> Bool {
        guard let bin = CLI.locate() else { return false }
        let p = Process()
        (p.executableURL, p.arguments) = (bin, ["--stdin-secrets"] + args)
        if let home { p.environment = ProcessInfo.processInfo.environment.merging(["LOCKTIGHT_HOME": home.path]) { $1 } }
        let input = Pipe()
        (p.standardInput, p.standardOutput, p.standardError) = (input, FileHandle.nullDevice, FileHandle.nullDevice)
        guard (try? p.run()) != nil else { return false }
        let secrets = ["PASSPHRASE": passphrase, "NEW_PASSPHRASE": passphrase].merging(more) { $1 }
        input.fileHandleForWriting.write(Data((secrets.map { "\($0)=\($1)\n" }.joined() + "\n").utf8))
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
        Hands.hideWindows()
        let t = URL(fileURLWithPath: dir).resolvingSymlinksInPath()
        do {
            switch name {
            case "vault": try await vaultStory(model, t, passphrase)
            case "macs": try await macsStory(model, t, passphrase)
            case "unsent": try await unsentStory(model, t, passphrase)
            case "backup": try await backupStory(model, t)
            case "care": try await careStory(model, t)
            case "upkeep": try await upkeepStory(model, t, passphrase)
            case "words": try await wordsStory(model, t, passphrase)
            case "places": try await placesStory(model, t)
            case "held": try await heldStory(model, t, passphrase)
            case "cut": try await cutStory(model, t, passphrase)
            case "gone": try await goneStory(model, t, passphrase)
            case "timer": try await timerStory(model, t, passphrase)
            case "sharing": try await sharingStory(model, t, passphrase)
            case "changes": try await changesStory(model, t, passphrase)
            case "damage": try await damageStory(model, t, passphrase)
            case "update": try await updateStory(model, t, passphrase)
            default: check(false, "there is a story \(name)")
            }
        } catch {
            if !(error is Stop) { check(false, "\(error)") }
        }
        await model.lockNow()
        check(!Hands.seen, "nobody could see a window of this test")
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

    /// The first start after an update: an earlier release made everything that is on this Mac
    /// (scripts/upgrade-test.py), and its app saved these settings.
    static func updateStory(_ model: AppModel, _ t: URL, _ passphrase: String) async throws {
        struct Sees: Decodable {
            var vaults: [String], edits: [String], deleted: String, offline: String, id: String, count: Int
            /// The folder that the earlier version shared, if it could do that.
            var share: String?
        }
        let main = mainWindow(model)
        let said = ProcessInfo.processInfo.environment["LOCKTIGHT_GUITEST_SEES"] ?? ""
        guard let sees = try? JSONDecoder().decode(Sees.self, from: Data(said.utf8)) else {
            return try step(main, "the script says what is here", false)
        }
        let wrong = settingsOfBuild1()
        try step(main, "the settings of the earlier app stay as they were\(wrong.isEmpty ? "" : ": not \(wrong)")", wrong.isEmpty)
        // A helper that was not stopped for the update still answers.
        func reads<T: Decodable>(_ type: T.Type, _ cmd: String) -> String? {
            let d = try? Data(contentsOf: t.appendingPathComponent("\(cmd).json"))
            return d.flatMap { try? LT.decoder.decode(type, from: $0) } == nil ? cmd : nil
        }
        let unread = [reads(MountStatus.self, "status"), reads(PlanReply.self, "changes"), reads(PinsReply.self, "pins"),
                      reads(StorageReply.self, "storage"), reads(DeletedReply.self, "deleted"), reads(InspectReply.self, "inspect"),
                      reads(ParityReply.self, "parity"), reads(CheckPlanReply.self, "check_plan"),
                      reads(RepairPlanReply.self, "repair_plan"), reads(ResumePlanReply.self, "resume_plan"),
                      sees.share.flatMap { _ in reads(SharingState.self, "sharing") }].compactMap { $0 }
        try step(main, "it reads what the earlier helper says\(unread.isEmpty ? "" : ": not \(unread)")", unread.isEmpty)

        model.settings.selectedVault = sees.id
        await model.start()
        try await see(main, "LockTight is locked")
        try step(main, "both vaults are listed by their names", Set(model.vaults.compactMap(\.name)) == Set(sees.vaults)
                 && model.vault?.name == sees.vaults.first)
        try await unlock(main, passphrase)
        try await open(main, "Finder Changes")
        for e in sees.edits { try await see(main, e) }
        try step(main, "\(sees.count) edits wait", model.status?.stagedItems == sees.count && model.status?.incompleteItems == 0)
        try await open(main, "Offline Files")
        try await see(main, sees.offline)
        try await open(main, "Recently Deleted")
        try await see(main, sees.deleted)
        try await open(main, "Local Sharing")
        try await see(main, sees.share ?? "No folder is shared yet")
        try step(main, "sharing is off, and so is older encryption", model.sharing.state?.on == false && model.sharing.state?.allowTls12 == false)
        try await open(main, "Backups")
        try await see(main, "Back Up Now")
        try step(main, "the backup has its versions and its key", model.backups.status?.versions.count == 2 && model.backups.status?.needsKeyCheck == false)
        // The edits stay for the script, so nothing may go up here.
        let uploads = Hands("Uploads", Form { AutoUploadSettings() }.formStyle(.grouped).environment(model),
                            size: NSSize(width: 520, height: 760))
        model.pauseAutoUploads(.untilResumed)
        model.settings.autoUploadWhen = .changes
        try await press(uploads, "Upload Finder changes automatically")
        try await see(uploads, "Wait after the last change")
        let next = model.nextAutoUpload?.timeIntervalSinceNow ?? 0
        try step(uploads, "uploads after changes count from now", next > 500 && next <= 601 && !model.jobRunning)
        try await lock(main)
    }

    /// What the app reads from the settings that build 1 saves, all of them set to something else than
    /// the default. Returns those that come out different.
    static func settingsOfBuild1() -> [String] {
        let name = "locktight-selftest-build1-\(getpid())"
        let d = UserDefaults(suiteName: name)!
        defer { d.removePersistentDomain(forName: name) }
        let saved: [String: Any] = [
            "autoLockMinutes": 15, "onSleep": "never", "internetMode": "fast", "ssdCache": 20e9, "ramCache": 3e9,
            "zipFolders": false, "selectedVault": "0b9e92e583e069b9a4834a34f97b80ca", "checkOnMetered": true,
            "autoUploadEnabled": false, "autoUploadEvery": 6, "autoUploadUnit": "hours", "autoUploadStart": 510,
            "autoUploadOnMetered": true, "autoUploadAskAbove": 10, "autoUploadConfiguredAt": 1_790_000_000.0,
            "autoUploadHandledThrough": 1_790_000_100.0, "autoUploadsPausedUntil": 1_990_000_000.0,
            "lastAutoUpload": 1_790_000_200.0, "lastAutoTry": 1_790_000_300.0, "lastAutoProblem": "no Internet",
        ]
        d.setValuesForKeys(saved)
        let s = AppSettings(defaults: d)
        func time(_ d: Date?) -> Double? { d?.timeIntervalSince1970 }
        let read: [String: Bool] = [
            "autoLockMinutes": s.autoLockMinutes == 15, "onSleep": s.onSleep == .never, "internetMode": s.internetMode == .fast,
            "ssdCache": s.ssdCache == 20_000_000_000, "ramCache": s.ramCache == 3_000_000_000, "zipFolders": !s.zipFolders,
            "selectedVault": s.selectedVault == saved["selectedVault"] as? String, "checkOnMetered": s.checkOnMetered,
            "autoUploadEnabled": !s.autoUploadEnabled, "autoUploadEvery": s.autoUploadChoice == .init(every: 6, unit: .hours),
            "autoUploadStart": s.autoUploadStart == 510, "autoUploadOnMetered": s.autoUploadOnMetered,
            "autoUploadAskAbove": s.autoUploadAskAbove == 10, "autoUploadConfiguredAt": time(s.autoUploadConfiguredAt) == 1_790_000_000,
            "autoUploadHandledThrough": time(s.autoUploadHandledThrough) == 1_790_000_100,
            "autoUploadsPausedUntil": time(s.autoUploadsPausedUntil) == 1_990_000_000,
            "lastAutoUpload": time(s.lastAutoUpload) == 1_790_000_200, "lastAutoTry": time(s.lastAutoTry) == 1_790_000_300,
            "lastAutoProblem": s.lastAutoProblem == "no Internet",
            // It has none for these, and an update does not change what the app does.
            "autoUploadWhen": s.autoUploadWhen == .times, "autoUploadWait": s.autoUploadWait == 10,
        ]
        // The earlier app would still find them, too.
        let kept = saved.filter { !($0.value as! NSObject).isEqual(d.object(forKey: $0.key)) }
        return (read.filter { !$0.value }.map(\.key) + kept.map { "\($0.key) (changed)" }).sorted()
    }

    /// Uploads that begin some time after the last change. The time is moved here. The changes come
    /// from another device, because an app needs a permission of macOS to use the folder itself.
    static func changesStory(_ model: AppModel, _ t: URL, _ passphrase: String) async throws {
        // A file has to be unchanged for 30 seconds before the app takes it. Here 1.5 have to do.
        setenv("LOCKTIGHT_TEST_QUIET_MS", "1500", 1)
        defer { unsetenv("LOCKTIGHT_TEST_QUIET_MS") }
        let drive = folder(t, "drive"), work = folder(t, "src/Work")
        for i in 0..<60 { write(work.appendingPathComponent("old \(i).txt"), 300) }
        var made = await makeVault(t, drive, passphrase)
        made = await tool(passphrase, ["put", work.path, "-y"]) && made
        made = await tool(passphrase, ["test-stage", "before.bin", "--size", "100KiB"]) && made
        await model.start()
        let main = mainWindow(model)
        let menu = Hands("Menu", MenuContent().environment(model), size: NSSize(width: 340, height: 600))
        let uploads = Hands("Uploads", Form { AutoUploadSettings() }.formStyle(.grouped).environment(model),
                            size: NSSize(width: 520, height: 760))
        try step(main, "a vault, and one change that waits", made)
        let longest = "If the changes never stop, the upload starts after "

        print("== Settings")
        try await press(uploads, "Upload Finder changes automatically")
        try await see(uploads, "Pick a time when this Mac is usually on")
        try await pick(uploads, "After changes")
        try await see(uploads, "Every change starts the wait again")
        try await see(uploads, longest + "1 hour.")
        try await pick(uploads, "1 hour")
        try await see(uploads, longest + "4 hours.")
        try await pick(uploads, "10 minutes")
        try await see(uploads, "10 minutes after the next change")
        try step(uploads, "nothing else was changed by it", model.settings.autoUploadWhen == .changes
                 && model.settings.autoUploadChoice == .init(every: 1, unit: .days) && model.settings.autoUploadStart == 720)

        /// On a busy Mac the window is there before the app knows what waits.
        func unlocked() async throws {
            try await unlock(main, passphrase)
            _ = await wait("what waits") { model.status != nil }
        }

        print("== What waited before the unlock")
        try await unlocked()
        /// The upload of `what` has ended, and nothing is left to upload.
        func goesUp(_ what: String, _ version: inout UInt64) async throws {
            _ = await wait(what, timeout: 60) { !model.jobRunning && model.status?.stagedItems == 0 }
            let now = model.status?.vaultVersion ?? 0
            try step(main, what, model.status?.stagedItems == 0 && now == version + 1)
            version = now
        }
        var version = (model.status?.vaultVersion ?? 0)
        if model.status?.stagedItems == 0 { version -= 1 }
        try await goesUp("it goes up at once", &version)

        let port = freePort(), base = "https://127.0.0.1:\(port)/work/", secret = "device-password-1"
        try await model.changeSharing(.set(SharingChange(port: port, bindInterfaces: ["lo0"])))
        try await model.changeSharing(.share(ShareDraft(slug: "work", rootPath: "/Work", mode: .readWrite,
                                                        username: "work", password: secret)))
        try await model.changeSharing(.allow("127.0.0.1"))
        try await model.changeSharing(.turn(true))
        let device = TestDevice(user: "work", password: secret)
        func put(_ name: String, _ body: Data, done: Bool = true) async -> Bool {
            let r = await device.ask("PUT", base + name, body: body)
            await model.poll()
            if done { try? await Task.sleep(nanoseconds: 1_600_000_000) }
            return [201, 204].contains(r.status)
        }
        func put(_ name: String, _ text: String, done: Bool = true) async -> Bool {
            await put(name, Data(text.utf8), done: done)
        }
        /// So many minutes later nothing has begun.
        func quiet(_ minutes: Double, _ what: String) async throws {
            model.pretendLater += minutes * 60
            for _ in 0..<3 {
                await model.poll()
                try? await Task.sleep(nanoseconds: 300_000_000)
            }
            try step(main, what, !model.jobRunning && model.status?.vaultVersion == version)
        }
        func later(_ minutes: Double) async {
            model.pretendLater += minutes * 60
            await model.poll()
        }
        /// The upload of a large file is under way, and paused.
        func pausedMidway() async throws {
            _ = await wait("the upload to begin", timeout: 20) { model.jobRunning }
            while model.jobRunning, (model.job?.bytesUploaded ?? 0) == 0 {
                try? await Task.sleep(nanoseconds: 5_000_000)
                await model.poll()
            }
            await model.pauseUpload()
            _ = await wait("the pause", timeout: 20) { model.job?.transferState == .paused }
            let sent = model.job?.bytesUploaded ?? 0
            try step(main, "it is paused after \(sent) bytes", sent > 0 && model.jobRunning)
        }
        func large(_ size: Int) -> Data {
            let u = t.appendingPathComponent("large")
            write(u, size)
            return (try? Data(contentsOf: u)) ?? Data()
        }

        print("== Every change starts the wait again")
        try step(main, "a new file", await put("plan.txt", "first"))
        try await see(main, "if nothing changes until then")
        try await see(menu, "if nothing changes until then")
        try await quiet(9, "nothing after 9 minutes")
        try step(main, "it is saved again", await put("plan.txt", "second"))
        try await quiet(9, "nothing 9 minutes after that")
        try step(main, "another file", await put("list.txt", "one"))
        try await quiet(9.5, "nothing 9 minutes after that one")
        await later(1)
        try await goesUp("then both go up, in one upload", &version)
        try step(main, "without a notification", !Notifier.last.contains("Finder changes uploaded"))
        try await quiet(600, "nothing more without a change")

        print("== A file that is being saved just then")
        try step(main, "a change", await put("list.txt", "one and a half", done: false))
        await later(10.1)
        try await see(main, "list.txt (it is still being saved)")
        try step(main, "it is left out", !model.jobRunning && model.status?.stagedItems == 1 && model.status?.vaultVersion == version)
        try? await Task.sleep(nanoseconds: 1_600_000_000)
        try await quiet(9, "and not tried again at once")
        await later(1.1)
        try await goesUp("the next try takes it", &version)
        try step(main, "and nothing waits any more", !model.autoUploadHeld && model.autoUploadWaiting == nil)

        print("== Changes while it uploads")
        try step(main, "a large file", await put("large.bin", large(250_000_000)))
        await later(10.1)
        try await pausedMidway()
        try step(main, "a file comes meanwhile", await put("list.txt", "two"))
        await model.resumeUpload()
        _ = await wait("the upload to end", timeout: 60) { !model.jobRunning }
        await model.poll()
        version += 1
        try step(main, "the other one is left", model.status?.stagedItems == 1 && model.status?.vaultVersion == version)
        try await quiet(9, "it has a wait of its own")
        await later(1.5)
        try await goesUp("and goes up after it", &version)

        print("== Stopped by the person")
        try step(main, "the large file again", await put("large.bin", large(260_000_000)))
        await later(10.1)
        try await pausedMidway()
        await model.stopUpload()
        _ = await wait("the stop", timeout: 30) { !model.jobRunning }
        try await quiet(600, "it does not begin again by itself")
        try await see(main, "10 minutes after the next change")
        try step(main, "the next change", await put("list.txt", "three"))
        await later(10.1)
        try await goesUp("takes it along", &version)

        print("== More deletions than it may do alone")
        Notifier.withdraw(.lockSoon)
        for i in 0..<55 { _ = await device.ask("DELETE", base + "old%20\(i).txt") }
        await model.poll()
        try step(main, "55 files are deleted", model.status?.stagedItems == 55)
        await later(10.1)
        _ = await wait("the upload to be held", timeout: 20) { model.autoUploadHeld }
        try step(main, "it waits for the person: \(Notifier.last)", Notifier.last.contains("would delete or replace 55 files"))
        try await see(main, "these changes delete or replace 55 files")
        Notifier.post("another", "one")
        try await quiet(600, "it is not tried again")
        _ = await device.ask("DELETE", base + "old%2055.txt")
        await model.poll()
        try await quiet(10.1, "with one more it waits still")
        _ = await wait("the new number", timeout: 10) { model.autoUploadWaiting?.contains("56 files") == true }
        try step(main, "and it does not say so twice", model.autoUploadHeld && Notifier.last == "another: one")
        try await open(main, "Finder Changes")
        try await see(main, "old 7.txt")
        try await press(main, "Upload These Changes")
        try await press(main, "Upload")
        try await goesUp("the person uploads them", &version)
        try step(main, "and nothing waits any more", !model.autoUploadHeld && model.autoUploadWaiting == nil)

        print("== It fails")
        let store = drive.appendingPathComponent("LockTight").path
        func storageWritable(_ yes: Bool) throws {
            try FileManager.default.setAttributes([.posixPermissions: yes ? 0o700 : 0o500], ofItemAtPath: store)
        }
        try storageWritable(false)
        defer { try? storageWritable(true) }
        try step(main, "a change", await put("list.txt", "three and a half"))
        await later(10.1)
        _ = await wait("the upload to fail", timeout: 30) { !model.jobRunning && model.autoUploadWaiting?.contains("the last try failed") == true }
        try step(main, "it says why: \(model.autoUploadWaiting ?? "nothing")", model.status?.stagedItems == 1 && !model.autoUploadHeld)
        try await quiet(14, "it is not tried all the time")
        try storageWritable(true)
        await later(1.1)
        try await goesUp("a quarter of an hour later it works", &version)
        try step(main, "and nothing waits any more", model.autoUploadWaiting == nil)

        print("== Paused")
        model.pauseAutoUploads(.untilResumed)
        try step(main, "a change", await put("list.txt", "four"))
        try await quiet(600, "nothing begins during the pause")
        model.resumeAutoUploads()
        try await goesUp("it goes up when the pause ends", &version)

        print("== The automatic lock")
        func opened(_ minutes: Double) { model.unlockedAt = Date().addingTimeInterval(-minutes * 60) }
        try step(main, "a change", await put("list.txt", "five"))
        // The lock waits until no app has used the folder for a minute.
        model.pretendUse = FolderUse(writtenAgo: 61)
        opened(61)
        try await see(main, "LockTight is locked", within: 60)
        try await unlocked()
        version += 1
        try step(main, "it went up before the vault locked", model.status?.stagedItems == 0 && model.status?.vaultVersion == version)
        try await model.changeSharing(.turn(true))
        model.pauseAutoUploads(.untilResumed)
        try step(main, "a change during a pause", await put("list.txt", "six"))
        opened(61)
        try await see(main, "LockTight is locked", within: 60)
        try await unlocked()
        try step(main, "that one stays here", model.status?.stagedItems == 1 && model.status?.vaultVersion == version)
        model.pretendUse = nil
        model.resumeAutoUploads()
        try await goesUp("until the pause ends", &version)

        print("== Back to set times")
        try await model.changeSharing(.turn(true))
        try step(main, "a change", await put("list.txt", "seven"))
        try await pick(uploads, "At set times")
        try await quiet(600, "it waits for the time")
        try await see(main, "12:00")
        try await pick(uploads, "After changes")
        try await quiet(9, "a new setting starts the wait again")
        await later(1.1)
        try await goesUp("and then it goes up", &version)
        device.end()
        try await lock(main)

        let out = folder(t, "out")
        let got = await tool(passphrase, ["get", "/Work", out.path])
        func text(_ n: String) -> String? { try? String(contentsOf: out.appendingPathComponent("Work/\(n)"), encoding: .utf8) }
        let size = try? files(out.appendingPathComponent("Work/large.bin"))
        try step(main, "the vault has the last state of everything", got && text("plan.txt") == "second" && text("list.txt") == "seven"
                 && size == 260_000_000 && text("old 7.txt") == nil && (try? files(out.appendingPathComponent("Work/old 57.txt"))) == 300)
    }

    private static func files(_ u: URL) throws -> Int? {
        try FileManager.default.attributesOfItem(atPath: u.path)[.size] as? Int
    }

    /// The automatic lock says when it comes, can be put off, and does not cut off a copy. The time
    /// is moved here, and what the vault says about the use of the folder.
    static func timerStory(_ model: AppModel, _ t: URL, _ passphrase: String) async throws {
        let drive = folder(t, "drive"), src = folder(t, "src/photos")
        for i in 0..<4 { write(src.appendingPathComponent("\(i).bin"), 3_000_000) }
        var made = await makeVault(t, drive, passphrase)
        made = await tool(passphrase, ["put", src.path, "-y"]) && made
        await model.start()
        let main = mainWindow(model)
        let menu = Hands("Menu", MenuContent().environment(model), size: NSSize(width: 340, height: 500))
        try step(main, "a vault", made)
        func opened(_ minutes: Double) { model.unlockedAt = Date().addingTimeInterval(-minutes * 60) }
        func says(_ s: AutoLockPolicy.Step) async -> Bool {
            await wait("the timer to say \(s)", timeout: 15) { model.lockStep == s }
        }

        print("== The last minutes")
        try await unlock(main, passphrase)
        try await see(main, "Automatic lock")
        try await see(main, "Locks in")
        try step(main, "nothing is asked an hour before", !main.dump().contains("Stay Unlocked"))
        opened(56)
        try step(main, "four minutes before the lock", await says(.soon))
        try step(main, "it is told: \(Notifier.last)", Notifier.last.hasPrefix("LockTight locks in 5 minutes")
                 && Notifier.last.contains("for another hour") && Notifier.standing == [.lockSoon])
        try step(main, "the menu bar shows \(model.menuText ?? "nothing")", model.menuText == "4 min")
        try await see(menu, "Stay Unlocked")
        try await press(main, "Stay Unlocked")
        try step(main, "nothing next to the icon any more", model.menuText == nil)
        try step(main, "another hour, and the notification is gone", model.lockStep == .open && Notifier.standing.isEmpty
                 && (model.autoLockDeadline ?? .distantPast).timeIntervalSinceNow > 59 * 60)
        opened(57)
        try step(main, "told again", await says(.soon) && Notifier.standing == [.lockSoon])
        Notifier.answered(Notifier.stayUnlocked)
        try step(main, "its button does the same", model.lockStep == .open && Notifier.standing.isEmpty && model.phase == .unlocked)
        let general = Hands("General", GeneralSettings().environment(model), size: NSSize(width: 560, height: 700))
        try await press(general, "Tell me 5 minutes before")
        opened(57)
        try step(main, "not told when that is off", await says(.soon) && Notifier.standing.isEmpty && model.menuText == nil)
        try await press(general, "Tell me 5 minutes before")
        try await pick(general, "4 hours")
        try step(main, "a longer time counts at once", await says(.open))
        try await pick(general, "1 hour")

        print("== Notifications are turned off")
        try step(main, "nothing is said while they are on", !main.dump().contains("Notifications are off"))
        Notifier.pretendOff = true
        await model.checkNotifications()
        try await see(main, "Notifications are off for LockTight")
        try await see(general, "Only the menu bar shows it")
        try await press(main, "Open System Settings…")
        try await press(general, "Open System Settings…")
        try step(main, "both open System Settings", Notifier.settingsOpened == 2)
        try await press(main, "No Thanks")
        try step(main, "not said again", model.settings.askedAboutNotifications && !main.dump().contains("Notifications are off"))
        Notifier.pretendOff = false
        await model.checkNotifications()
        try step(general, "they are on again", await wait("the hint to go") { !general.dump().contains("Notifications are off") })
        general.window.orderOut(nil)

        print("== A copy is running")
        model.pretendUse = FolderUse(writtenAgo: 2)
        opened(70)
        try step(main, "the lock waits", await says(.wait(.copy)))
        try await see(main, "Locks when the copying is done")
        try await see(menu, "Locks when the copying is done")
        try? await Task.sleep(nanoseconds: 3_000_000_000)
        try step(main, "still unlocked", model.phase == .unlocked)
        opened(60 + 12 * 60 + 1)
        try await see(main, "LockTight is locked", within: 30)
        try await unlock(main, passphrase)
        opened(70)
        try step(main, "it waits again", await says(.wait(.copy)))
        model.pretendUse = FolderUse(writtenAgo: 60)
        try await see(main, "LockTight is locked", within: 30)

        print("== Locking by hand, or going to sleep, in the middle of a copy")
        model.pretendUse = FolderUse(readAgo: 1)
        try await unlock(main, passphrase)
        _ = await wait("the use of the folder") { model.copying }
        try await press(main, "Lock")
        try await see(main, "An app is copying files")
        try await see(menu, "Locks when the copying is done")
        try step(main, "still unlocked", model.phase == .unlocked && model.lockWhenIdle && model.quitWouldCutOffCopy)
        try await press(menu, "Cancel")
        try step(main, "and stays so", !model.lockWhenIdle)
        try await press(main, "Lock")
        try await press(main, "Lock Now")
        try await see(main, "LockTight is locked", within: 30)
        try await unlock(main, passphrase)
        _ = await wait("the use of the folder") { model.copying }
        model.macWillSleep()
        try step(main, "asleep with the copy", model.phase == .unlocked && model.lockWhenIdle)
        model.pretendUse = FolderUse(readAgo: 11)
        try await see(main, "LockTight is locked", within: 30)

        print("== Offline files")
        model.pretendUse = nil
        try await unlock(main, passphrase)
        try await model.control?.send(.pin("/photos"))
        try await open(main, "Offline Files")
        try await see(main, "/photos")
        _ = await wait("the download", timeout: 30) { (model.status?.ssd.pinnedBytes ?? 0) > 8_000_000 && model.status?.inUse?.offlineLeft == nil }
        try step(main, "they are here", (model.status?.ssd.pinnedBytes ?? 0) > 8_000_000 && model.status?.offlineProblem == nil)
        model.pretendUse = FolderUse(offlineLeft: 5_000_000_000, offlineAgo: 100)
        try await see(main, "Downloading: ")
        opened(70)
        try step(main, "the lock waits for them", await says(.wait(.download)))
        try await press(main, "Lock")
        try await see(main, "LockTight is locked", within: 30)
        try await unlock(main, passphrase)
        try await open(main, "Offline Files")
        try await see(main, "/photos")
        try await press(main, "Remove")
        try await see(main, "Nothing kept offline")
        model.pretendUse = nil
        try await lock(main)
    }

    /// Local sharing, from the first folder to the last connection. Sharing listens on this Mac only,
    /// so that macOS has nothing to ask.
    static func sharingStory(_ model: AppModel, _ t: URL, _ passphrase: String) async throws {
        let drive = folder(t, "drive"), photos = folder(t, "src/Photos")
        try Data("a day at the sea".utf8).write(to: photos.appendingPathComponent("sea.txt"))
        write(photos.appendingPathComponent("film.bin"), 30_000_000)
        var made = await makeVault(t, drive, passphrase)
        made = await tool(passphrase, ["put", photos.path, "-y"]) && made
        await model.start()
        let main = mainWindow(model)
        let menu = Hands("Menu", MenuContent().environment(model), size: NSSize(width: 340, height: 500))
        try step(main, "a vault with a folder", made)
        try await unlock(main, passphrase)
        let port = freePort(), other = freePort(besides: port), base = "https://127.0.0.1:\(port)/photos/"
        let parts = "Server 127.0.0.1, port \(port), path photos"
        var secret = ""
        func ask(_ path: String, put: String? = nil, password: String? = nil) async -> TestDevice.Reply {
            let phone = TestDevice(user: "photos", password: password ?? secret, expect: model.sharing.state?.certificate?.fingerprint)
            defer { phone.end() }
            return await phone.ask(put == nil ? "GET" : "PUT", base + path, body: put.map { Data($0.utf8) })
        }

        print("== Share a folder")
        try await open(main, "Local Sharing")
        try await see(main, "No folder is shared yet")
        try step(main, "it cannot be turned on without a folder", !(await main.press("Local sharing", within: 1)))
        try await press(main, "Share a Folder…")
        try await see(main, "No folder chosen")
        Hands.picks = [t]
        try await press(main, "Choose…")
        try await see(main, "Only folders inside the LockTight folder can be shared")
        Hands.picks = [URL(fileURLWithPath: model.mountpoint ?? "/").appendingPathComponent("Photos")]
        try await press(main, "Choose…")
        try await see(main, "/Photos")
        try await press(main, "Share Folder")
        try await see(main, "Read Only")
        try await model.changeSharing(.set(SharingChange(bindInterfaces: ["lo0"])))
        try await see(main, "This Mac only")
        try await type(main, String(port), 1, as: "another port")
        try await press(main, "Change Port")
        _ = await wait("the new port") { model.sharing.state?.port == port }
        try await press(main, "Local sharing")
        try await see(main, "Sharing is on")
        try await see(main, "1 folder, no device connected")

        print("== A firewall that keeps everybody out")
        let firewall = "The firewall of this Mac turns every other device away"
        try step(main, "nothing is said about it before", !main.dump().contains(firewall))
        model.sharing.pretendFirewall = true
        try await see(main, firewall)
        try await see(main, "Open Firewall…")
        try await press(main, "Connect a Device…")
        try await press(main, "Linux")
        try await see(main, base.replacingOccurrences(of: "https://", with: "davs://"))
        try step(main, "only the whole address is there", !main.dump().contains(parts))
        try await press(main, "Mac")
        try await see(main, "Finder can open the folder only if you allow older encryption")
        try await see(main, parts)
        try await press(main, "Done")
        model.sharing.pretendFirewall = false
        _ = await wait("the warning to go") { !main.dump().contains(firewall) }
        try step(main, "the warning goes with its reason", !main.dump().contains(firewall))

        print("== A device that nobody has allowed")
        let id = model.sharing.state?.shares.first?.id ?? ""
        secret = try await model.sharePassword(id)
        var r = await ask("sea.txt")
        try step(main, "it is turned away", r.status == 0)
        try await see(main, "Not allowed yet")
        try await see(menu, "A new device wants to connect")
        try await press(main, "Connect a Device…")
        try await see(main, base)
        try await see(main, parts)
        try await see(main, "These devices were turned away")
        Clipboard.pretend = nil
        try await press(main, "Copy Password")
        try step(main, "the password is copied", Clipboard.pretend == secret)
        try await press(main, "Copy Address")
        try step(main, "the address is copied", Clipboard.pretend == base)
        try step(main, "the password is not shown", !main.dump().contains(secret))
        try await press(main, "Show")
        try await see(main, secret)
        try await press(main, "Allow")
        try await see(main, "A new device is turned away the first time")
        try await press(main, "Done")
        r = await ask("sea.txt", password: "not-the-password")
        try step(main, "a wrong password is refused", r.status == 401)
        try await see(main, "Wrong password")
        r = await ask("sea.txt")
        try step(main, "the right one opens the file", r.status == 200 && r.body == Data("a day at the sea".utf8))
        r = await ask("new.txt", put: "x")
        try step(main, "it can only read", r.status == 403)

        print("== Blocked in the middle of a copy")
        let phone = TestDevice(user: "photos", password: secret, isSlow: true)
        let slow = Task { await phone.ask("GET", base + "film.bin") }
        try await see(main, "Block & Disconnect")
        try await see(menu, "1 device connected")
        try await see(main, "1 folder, 1 device connected")
        try await press(main, "Block & Disconnect")
        _ = await wait("its connection to end", timeout: 3) { model.sharing.devices.activeClients == 0 }
        phone.isSlow = false // It still has a few megabytes to read.
        r = await slow.value
        phone.end()
        try step(main, "the copy ends at once, after \(r.body.count) of 30000000 bytes", r.failed && r.body.count < 30_000_000)
        r = await ask("sea.txt")
        try step(main, "and it does not come back", r.status == 0)
        try await see(main, "Remove 127.0.0.1")
        try await press(main, "Remove 127.0.0.1")
        try await see(main, "Not allowed yet")
        try await type(main, "127.0.0.0/8", 0, as: "a network")
        try await press(main, "Allow Address")
        _ = await wait("the network to be allowed") { model.sharing.state?.allowlist == ["127.0.0.0/8"] }
        r = await ask("sea.txt")
        try step(main, "allowed by its network", r.status == 200)
        try await type(main, "0.0.0.0/0", 0, as: "the whole internet")
        try await press(main, "Allow Address")
        _ = await wait("a reason why not") { model.banner != nil }
        try step(main, "the whole internet is not allowed", model.sharing.state?.allowlist == ["127.0.0.0/8"])

        print("== Change it")
        try await press(main, "Edit…")
        try await press(main, "Read and Write")
        try await press(main, "Save Changes")
        try await see(main, "Read and Write")
        r = await ask("new.txt", put: "from the phone")
        try step(main, "a file comes from the other device", r.status == 201)
        _ = await wait("one change to upload") { model.status?.stagedItems == 1 }
        let old = secret
        try await press(main, "Edit…")
        _ = await wait("the password") { main.dump().contains("It is kept with the vault's key") }
        try await press(main, "New Password")
        try await see(main, "Devices that use the earlier password are cut off")
        try await press(main, "Save Changes")
        _ = await wait("the sheet to close") { !main.dump().contains("Save Changes") }
        secret = try await model.sharePassword(id)
        r = await ask("sea.txt", password: old)
        try step(main, "the earlier password is refused", old != secret && r.status == 401)
        r = await ask("sea.txt")
        try step(main, "the new one works", r.status == 200)
        try await press(main, "Share photos")
        _ = await wait("the folder to be off") { model.sharing.state?.shares.first?.enabled == false }
        r = await ask("sea.txt")
        try step(main, "one folder can be off", r.status == 403)
        try await press(main, "Share photos")
        _ = await wait("the folder to be on") { model.sharing.state?.shares.first?.enabled == true }

        print("== A program with older encryption, such as Finder")
        let finder = TestDevice(user: "photos", password: secret, expect: model.sharing.state?.certificate?.fingerprint, tls12: true)
        let more = "Allow older encryption (TLS 1.2)", issue = "could read it later with one"
        r = await finder.ask("GET", base + "sea.txt")
        try step(main, "it cannot connect", r.status == 0)
        try await see(main, "Older encryption")
        try await see(main, "You can allow TLS 1.2 under Address and security")
        try await press(main, "Connect a Device…")
        try await see(main, "127.0.0.1 could not connect")
        try await press(main, "Mac")
        try await see(main, "Finder can open the folder only if you allow older encryption")
        try await press(main, "Done")
        try step(main, "the switch is off", model.sharing.state?.allowTls12 == false)
        try step(main, "the mouse comes to the (i)", main.hover("About older encryption", true))
        try await see(main, "VLC 3 on a Mac")
        try step(main, "the mouse leaves it", main.hover("About older encryption", false))
        _ = await wait("the text to go") { !main.dump().contains(issue) }
        try step(main, "the text goes with it", !main.dump().contains(issue))
        try await press(main, "About older encryption")
        try await see(main, issue)
        try await see(main, "macOS 27.3 still needs it")
        try step(main, "a click keeps it open", main.hover("About older encryption", true) && main.hover("About older encryption", false))
        try? await Task.sleep(nanoseconds: 800_000_000)
        try await see(main, issue, within: 0)
        try await press(main, "About older encryption")
        _ = await wait("the text to go") { !main.dump().contains(issue) }
        try step(main, "until the next one", !main.dump().contains(issue))
        try await press(main, more)
        try await see(main, issue)
        try await press(main, "Don't show again")
        try await press(main, "Cancel")
        try step(main, "nothing changed", model.sharing.state?.allowTls12 == false && !model.settings.tls12NoteHidden)
        try await press(main, more)
        try await see(main, issue)
        try await press(main, "Allow TLS 1.2")
        _ = await wait("TLS 1.2 to be allowed") { model.sharing.state?.allowTls12 == true }
        r = await finder.ask("GET", base + "sea.txt")
        try step(main, "now it opens the file", r.status == 200 && r.body == Data("a day at the sea".utf8))
        r = await ask("sea.txt")
        try step(main, "and so does a newer one", r.status == 200)
        try await press(main, "Connect a Device…")
        try await press(main, "Mac")
        try await see(main, "In Finder choose Go > Connect to Server")
        try await press(main, "Done")
        try await press(main, more)
        _ = await wait("TLS 1.2 to be off") { model.sharing.state?.allowTls12 == false }
        try step(main, "off without a question", model.sharing.state?.allowTls12 == false && !main.dump().contains(issue))
        r = await finder.ask("GET", base + "sea.txt")
        try step(main, "it is turned away again", r.status == 0)
        try await press(main, more)
        try await see(main, issue)
        try await press(main, "Don't show again")
        try await press(main, "Allow TLS 1.2")
        _ = await wait("TLS 1.2 to be allowed") { model.sharing.state?.allowTls12 == true }
        try await press(main, more)
        _ = await wait("TLS 1.2 to be off") { model.sharing.state?.allowTls12 == false }
        try await press(main, more)
        _ = await wait("TLS 1.2 to be allowed") { model.sharing.state?.allowTls12 == true }
        try step(main, "the note is not shown again", model.sharing.state?.allowTls12 == true && !main.dump().contains(issue)
                 && AppSettings(defaults: UserDefaults(suiteName: "locktight-guitest-\(getpid())")!).tls12NoteHidden)
        try await press(main, more)
        _ = await wait("TLS 1.2 to be off") { model.sharing.state?.allowTls12 == false }
        finder.end()

        print("== A port that another program uses")
        let busy = Port(other)
        try await type(main, String(other), 1, as: "its port")
        try await press(main, "Change Port")
        _ = await wait("a reason why not") { model.banner?.text.contains("\(other)") == true }
        try step(main, "the port stays: \(model.banner?.text ?? "")", busy.isOpen && model.sharing.state?.port == port)
        r = await ask("sea.txt")
        try step(main, "and sharing goes on", r.status == 200)
        busy.close()

        print("== Off, by the menu bar, by locking and by sleep")
        try await press(menu, "Turn Off")
        try await see(main, "Sharing is off")
        r = await ask("sea.txt")
        try step(main, "nobody is there any more", r.status == 0)
        try await press(main, "Local sharing")
        try await see(main, "Sharing is on")
        try await lock(main)
        r = await ask("sea.txt")
        try step(main, "locking ends it", r.status == 0)
        try await unlock(main, passphrase)
        try await open(main, "Local Sharing")
        try await see(main, "Sharing is off")
        try await press(main, "Local sharing")
        try await see(main, "Sharing is on")
        try await pick(main, "Share Again After Unlocking")
        try await see(main, "Share Again After Unlocking")
        model.endSharingBeforeSleep()
        r = await ask("sea.txt")
        try step(main, "asleep, nobody can connect", r.status == 0)
        await model.continueSharingAfterSleep()
        r = await ask("sea.txt")
        try step(main, "and it goes on afterwards", r.status == 200)
        try await lock(main)
        try await unlock(main, passphrase)
        r = await ask("sea.txt")
        try step(main, "it comes back with the vault", r.status == 200)
        try await open(main, "Local Sharing")
        let early = await main.press("Keep this Mac awake", within: 1)
        try step(main, "a vault that locks by itself lets the Mac sleep", !early && !model.isKeptAwake)
        model.settings.autoLockMinutes = nil
        try await press(main, "Keep this Mac awake")
        _ = await wait("the Mac to be kept awake") { model.isKeptAwake }
        try await press(main, "Local sharing")
        _ = await wait("the Mac to be free to sleep") { !model.isKeptAwake }

        print("== Settings that are damaged, and the end")
        try await lock(main)
        let file = t.appendingPathComponent("home/vaults/\(model.vault?.id ?? "")/sharing.enc")
        var bytes = try Data(contentsOf: file)
        bytes[bytes.count / 2] ^= 1
        try bytes.write(to: file)
        try await unlock(main, passphrase)
        try await open(main, "Local Sharing")
        try await see(main, "Sharing cannot be used now")
        try await press(main, "Start Over…")
        try await press(main, "Start Over")
        try await see(main, "No folder is shared yet")
        let kept = try? Data(contentsOf: file.appendingPathExtension("old"))
        try step(main, "the damaged settings are kept", kept == bytes)
        Hands.picks = [URL(fileURLWithPath: model.mountpoint ?? "/").appendingPathComponent("Photos")]
        try await press(main, "Share a Folder…")
        try await press(main, "Choose…")
        try await press(main, "Drop-Box")
        try await press(main, "Share Folder")
        try await see(main, "Drop-Box")
        try await press(main, "Remove…")
        try await see(main, "Devices cannot open it any more")
        try await press(main, "Stop Sharing")
        try await see(main, "No folder is shared yet")
        try await lock(main)
    }

    /// A port of this Mac that is in use until it is closed.
    final class Port {
        private var fd: Int32
        private(set) var number = 0
        var isOpen: Bool { fd >= 0 && number > 0 }

        init(_ port: Int = 0) {
            fd = socket(AF_INET, SOCK_STREAM, 0)
            var a = sockaddr_in()
            a.sin_family = sa_family_t(AF_INET)
            a.sin_port = in_port_t(port).bigEndian
            a.sin_addr.s_addr = inet_addr("127.0.0.1")
            var size = socklen_t(MemoryLayout<sockaddr_in>.size)
            let s = fd
            let ok = withUnsafeMutablePointer(to: &a) { p in
                p.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.bind(s, $0, size) == 0 && listen(s, 1) == 0 && getsockname(s, $0, &size) == 0
                }
            }
            number = ok ? Int(UInt16(bigEndian: a.sin_port)) : 0
        }

        func close() {
            if fd >= 0 { Darwin.close(fd) }
            fd = -1
        }

        deinit { close() }
    }

    static func freePort(besides: Int = 0) -> Int {
        while true {
            let p = Port()
            if p.number != besides, p.number >= 1024 { return p.number }
        }
    }

    /// A small vault that "another Mac" made, or this one if `home` is nil.
    static func makeVault(_ t: URL, _ drive: URL, _ passphrase: String, home: URL? = nil, parity: String = "4+1") async -> Bool {
        await tool(passphrase, ["init", "--backend", "local:\(drive.path)", "--blob-size", "4MiB", "--kdf-memory-mib", "8",
                                "--parity", parity, "--save-kit", t.appendingPathComponent("kit.txt").path], home: home)
    }

    /// A blob is gone, and another one of its group is damaged, which no check has seen.
    static func damageStory(_ model: AppModel, _ t: URL, _ passphrase: String) async throws {
        let files = FileManager.default
        let drive = folder(t, "drive"), src = folder(t, "src/Films")
        for i in 0..<2 {
            write(src.appendingPathComponent("\(i).bin"), 7_000_000)
        }
        let made = await makeVault(t, drive, passphrase, parity: "4+2")
        let put = await tool(passphrase, ["put", src.path, "-y"])
        await model.start()
        let main = mainWindow(model)
        try step(main, "a vault with two files", made && put)
        try await unlock(main, passphrase)
        let stored = try await model.control?.send(.inspect, as: InspectReply.self, timeout: 60).items ?? []
        let blobs = stored.filter { $0.kind == "blob" }.map { drive.appendingPathComponent("LockTight/\($0.name)") }
        try step(main, "with \(blobs.count) blobs in one group", blobs.count >= 2)
        try files.removeItem(at: blobs[0])
        let h = try FileHandle(forUpdating: blobs[1])
        try h.seek(toOffset: 700_000)
        try h.write(contentsOf: Data(repeating: 7, count: 64))
        try h.close()

        try await open(main, "Check & Repair")
        try await press(main, "Repair…")
        try await press(main, "Repair", within: 30)
        try await jobEnds(main, model, "the repair ends")
        try await see(main, "The last repair could not rebuild everything")
        try await see(main, "the next preview includes it")
        try step(main, "it does not say that all is well", model.banner?.isError == true && model.banner?.text.contains("not everything") == true)
        try await press(main, "Repair…")
        try await see(main, "2 blobs rewritten")
        try await press(main, "Repair", within: 30)
        try await jobEnds(main, model, "the second repair ends")
        try step(main, "it says that it finished", model.banner?.isError == false && model.banner?.text == "Repair finished.")
        try step(main, "the other message is gone", !main.dump().contains("could not rebuild"))
        try await press(main, "Full Check…")
        try await press(main, "Start Check")
        try await see(main, "Everything checked is intact: 2 files", within: 60)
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
        let lists = try files.contentsOfDirectory(atPath: store.path).filter { n in
            let size = try store.appendingPathComponent(n).resourceValues(forKeys: [.fileSizeKey]).fileSize
            return !old.contains(n) && size == 1 << 20
        }
        try step(main, "there are two copies of the new file list", lists.count == 2)
        func lose(_ n: String) throws {
            try files.moveItem(at: store.appendingPathComponent(n), to: folder(t, "lost").appendingPathComponent(n))
        }
        try lose(lists[0])
        try await unlock(main, passphrase)
        try step(main, "one of them is enough", await wait("the vault to be open") { model.status?.readOnly == false })
        try await lock(main)
        try lose(lists[1])
        try await type(main, passphrase, as: "the passphrase")
        try await press(main, "Unlock")
        try await see(main, "The newest file list is missing", within: 60)
        try await press(main, "Restore File List…")
        try await type(main, passphrase, as: "the passphrase")
        try await press(main, "Check This Mac's Copy")
        try await press(main, "Put This Mac's Copy Back", within: 60)
        try await see(main, "The file list is back in storage", within: 60)
        try await unlock(main, passphrase)
        try await open(main, "Check & Repair")
        try await press(main, "Full Check…")
        try await press(main, "Start Check")
        try await see(main, "Everything checked is intact: 3 files", within: 60)

        print("== The same while the vault is open")
        for n in lists { try files.removeItem(at: store.appendingPathComponent(n)) }
        try await press(main, "Repair…")
        try await see(main, "puts this Mac's copy back", within: 60)
        try step(main, "a repair is not offered", !(await main.press("Repair", within: 1)))
        try await press(main, "Restore File List…")
        try await press(main, "Put This Mac's Copy Back", within: 60)
        try step(main, "both copies are there again", await wait("both copies") {
            lists.allSatisfy { files.fileExists(atPath: store.appendingPathComponent($0).path) }
        })
        try await press(main, "Full Check…", within: 60)
        try await press(main, "Start Check")
        try await jobEnds(main, model, "the check ends")
        try step(main, "all is well", model.status?.lastJob?.ok == true)
    }

    /// Finder changes that were never uploaded: discard them, and what Delete Vault does about them.
    static func unsentStory(_ model: AppModel, _ t: URL, _ old: String) async throws {
        let files = FileManager.default
        let drive = folder(t, "drive")
        let made = await makeVault(t, drive, old)
        let staged = await tool(old, ["test-stage", "one.bin", "--size", "300KiB"])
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

        print("== The passphrase is forgotten")
        try await press(main, "Forgot Your Passphrase?")
        try await see(main, "Set a New Passphrase")
        try await press(main, "Cancel")
        try await press(main, "Forgot Your Passphrase?")
        Hands.picks = [t.appendingPathComponent("kit.txt")]
        try await press(main, "Import Text File…")
        try await see(main, "24 of 24 words")
        let passphrase = "New-" + old
        try await type(main, passphrase, 1, as: "a new passphrase")
        try await type(main, passphrase, 2, as: "it again")
        try await press(main, "Set New Passphrase")
        try await see(main, "What Google Sees", within: 60)
        try await open(main, "Finder Changes")
        try await see(main, "one.bin")
        try await lock(main)
        try await type(main, old, as: "the one that was forgotten")
        try await press(main, "Unlock")
        try await see(main, "wrong passphrase", within: 60)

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
        let left = try files.contentsOfDirectory(atPath: drive.appendingPathComponent("LockTight").path)
            .filter { !$0.hasPrefix(".") && $0 != "Trash" }
        try step(main, "and the vault is gone", left.isEmpty)
    }

    /// The vault's disk is lost, another Mac deleted the vault, or only its newest file list is
    /// lost: how it leaves this Mac, and what is saved first.
    static func goneStory(_ model: AppModel, _ t: URL, _ passphrase: String) async throws {
        let files = FileManager.default
        let src = folder(t, "src"), saved = t.appendingPathComponent("saved")
        write(src.appendingPathComponent("letter.bin"), 90_000)
        await model.start()
        let main = mainWindow(model)
        // A vault with one file that is uploaded and one that is not, on a "disk" of its own.
        func vault(on disk: String) async throws -> URL {
            let d = folder(t, disk)
            let made = await makeVault(folder(t, "kit for \(disk)"), d, passphrase)
            let put = await tool(passphrase, ["put", src.appendingPathComponent("letter.bin").path, "-y"])
            let staged = await tool(passphrase, ["test-stage", "one.bin", "--size", "300KiB"])
            await model.refreshVaults()
            try step(main, "a vault with one unsent file", made && put && staged && model.phase == .locked)
            return d
        }
        let menu = Hands("Menu", MenuContent().environment(model), size: NSSize(width: 340, height: 500))
        func tryToUnlock() async throws {
            try await type(main, passphrase, as: "the passphrase")
            try await press(main, "Unlock")
        }
        func remove(typing id: String) async throws {
            try await press(main, "Remove from This Mac…")
            try await see(main, "Remove this vault from this Mac?")
            try step(main, "it waits for the vault's ID", !(await main.press("Remove from This Mac", within: 1)))
            try await type(main, id, as: "the vault's ID")
            try await press(main, "Remove from This Mac")
        }

        print("== The disk is not connected")
        let disk = try await vault(on: "disk"), away = t.appendingPathComponent("away")
        let id = model.vault?.shortId ?? ""
        try files.moveItem(at: disk, to: away)
        try await tryToUnlock()
        try await see(main, "The vault's folder is not there", within: 60)
        try await see(main, "If it is on a disk or a server, connect that and try again.")
        try await see(menu, "The vault's folder is not there. See What to Do…")
        try files.moveItem(at: away, to: disk)
        try await unlock(main, passphrase)
        try await lock(main)
        try step(main, "with the disk back, nothing is said any more", !(await main.shows("is not there", within: 1)))

        let noted = model.problemLog.lines()
        try step(main, "the problem is noted, without the folder: \(noted.last ?? "nothing")",
                 noted.contains { $0.hasSuffix(": storage gone") } && !noted.contains { $0.contains("lt-gui") || $0.contains("/disk") })

        print("== The disk is there after all")
        try files.moveItem(at: disk, to: away)
        try await tryToUnlock()
        try await see(main, "The vault's folder is not there", within: 60)
        try files.moveItem(at: away, to: disk)
        try await remove(typing: id)
        try await see(main, "so nothing was removed", within: 60)
        try await see(main, "unlock it and choose Delete Vault…")
        try step(main, "the vault stays", model.vaults.count == 1)

        print("== The disk is lost")
        try files.moveItem(at: disk, to: away)
        try await tryToUnlock()
        try await see(main, "The vault's folder is not there", within: 60)
        try await remove(typing: id)
        try await see(main, "Some files are only on this Mac", within: 60)
        try await see(main, "one.bin")
        try await see(main, "/letter.bin")
        try await press(main, "Cancel")
        try await see(main, "LockTight is locked")
        try step(main, "after Cancel the vault is still here", model.vaults.count == 1)
        try await remove(typing: id)
        try await see(main, "Some files are only on this Mac", within: 60)
        Hands.picks = [saved]
        try await type(main, "not the passphrase", as: "a wrong passphrase")
        try await press(main, "Save to a Folder, Then Remove…")
        try await see(main, "wrong passphrase", within: 60)
        try step(main, "nothing was made", !files.fileExists(atPath: saved.path))
        try await type(main, passphrase, as: "the passphrase")
        try await press(main, "Save to a Folder, Then Remove…")
        try await see(main, "Connect Google Drive", within: 60)
        let same = files.contentsEqual(atPath: saved.appendingPathComponent("Files from the vault/letter.bin").path,
                                       andPath: src.appendingPathComponent("letter.bin").path)
        let unsent = saved.appendingPathComponent("Changes that were not uploaded/one.bin")
        let size = try files.attributesOfItem(atPath: unsent.path)[.size] as? Int
        try step(main, "both files were saved first", same && size == 300 * 1024)
        try step(main, "the lost disk was not touched", try !files.contentsOfDirectory(atPath: away.appendingPathComponent("LockTight").path).isEmpty)

        print("== Another Mac deleted the vault")
        let second = try await vault(on: "second").appendingPathComponent("LockTight")
        for n in try files.contentsOfDirectory(atPath: second.path) where !n.hasPrefix(".") {
            try files.removeItem(at: second.appendingPathComponent(n))
        }
        // A file of somebody else. This unlock has the keys, so LockTight does not ask again.
        write(second.appendingPathComponent("0f0e0d0c-0b0a-0908-0706-050403020100"), 5000)
        try await tryToUnlock()
        try await see(main, "The vault's files are not there any more", within: 60)
        try await see(menu, "The vault's files are not there any more. See What to Do…")
        try await remove(typing: model.vault?.shortId ?? "")
        try await see(main, "Some files are only on this Mac", within: 60)
        let only = t.appendingPathComponent("only the changes")
        Hands.picks = [only]
        try await press(main, "Save Only the Changes, Then Remove…")
        try await see(main, "Connect Google Drive", within: 60)
        let copies = try files.contentsOfDirectory(atPath: only.path)
        try step(main, "the change was saved without the passphrase", copies.contains("one.bin") && !copies.contains("Files from the vault"))

        print("== The passphrase is forgotten, too")
        let forgotten = try await vault(on: "forgotten").appendingPathComponent("LockTight")
        try files.removeItem(at: forgotten)
        try await type(main, "not the passphrase", as: "a wrong passphrase")
        try await press(main, "Unlock")
        try await see(main, "The vault's folder is not there", within: 60)
        // The folder is there again with files of somebody else, so only the keys could tell.
        try files.createDirectory(at: forgotten, withIntermediateDirectories: true)
        write(forgotten.appendingPathComponent("0f0e0d0c-0b0a-0908-0706-050403020100"), 5000)
        try await type(main, "not the passphrase", as: "a wrong passphrase")
        try await press(main, "Unlock")
        try await see(main, "wrong passphrase", within: 60)
        try await press(main, "Forgot Your Passphrase?")
        try await press(main, "Vault's Files Gone for Good?")
        try await type(main, model.vault?.shortId ?? "", 0, as: "the vault's ID")
        try await press(main, "Remove from This Mac")
        try await see(main, "LockTight needs the passphrase", within: 60)
        try await press(main, "Continue Without It")
        try await see(main, "Some files are only on this Mac", within: 60)
        try await press(main, "Remove Without Saving")
        try await see(main, "Connect Google Drive", within: 60)
        try step(main, "the vault is gone from this Mac", model.vaults.isEmpty && model.forgotten == nil)

        print("== Delete a vault without its file list")
        let third = try await vault(on: "third").appendingPathComponent("LockTight")
        for n in try files.contentsOfDirectory(atPath: third.path) {
            // A file list is padded to 1 MiB, and a blob to 4 MiB here.
            let u = third.appendingPathComponent(n)
            if try u.resourceValues(forKeys: [.fileSizeKey]).fileSize == 1 << 20 { try files.removeItem(at: u) }
        }
        try await tryToUnlock()
        try await see(main, "The newest file list is missing", within: 60)
        try await press(main, "Delete Vault…")
        try await type(main, model.vault?.shortId ?? "", 0, as: "the vault's ID")
        try await type(main, passphrase, 1, as: "the passphrase")
        try await press(main, "Delete Vault")
        try await see(main, "The newest file list is missing", within: 60)
        try await press(main, "Cancel")
        try step(main, "after Cancel the vault is still here", model.vaults.count == 1)
        try await press(main, "Delete Vault…")
        try await type(main, model.vault?.shortId ?? "", 0, as: "the vault's ID")
        try await type(main, passphrase, 1, as: "the passphrase")
        try await press(main, "Delete Vault")
        try await press(main, "Delete Anyway", within: 60)
        try await see(main, "Some changes are only on this Mac", within: 60)
        try await press(main, "Discard and Delete Vault")
        try await see(main, "Connect Google Drive", within: 60)
        let left = try files.contentsOfDirectory(atPath: third.path).filter { !$0.hasPrefix(".") && $0 != "Trash" }
        try step(main, "its files are in the trash", left.isEmpty)

        print("== The Google account is gone")
        _ = try await vault(on: "fourth")
        // As if this one was on Google Drive, and Google signed LockTight out.
        let home = model.appFolder.deletingLastPathComponent(), config = home.appendingPathComponent("config.json")
        guard var c = try JSONSerialization.jsonObject(with: Data(contentsOf: config)) as? [String: Any],
              var all = c["vaults"] as? [String: [String: Any]] else { return check(false, "the list of vaults can be read") }
        for id in all.keys {
            all[id]?["backend"] = ["type": "drive"]
            try? files.removeItem(at: home.appendingPathComponent("vaults/\(id)/place.json"))
        }
        (c["vaults"], c["sum"]) = (all, nil)
        try JSONSerialization.data(withJSONObject: c).write(to: config)
        await model.refreshVaults()
        // The app does not know of the sign-out yet, so its page says that LockTight looks first.
        try await press(main, "Forgot Your Passphrase?")
        try await press(main, "Vault's Files Gone for Good?")
        try await see(main, "it stops if the vault's files are there after all")
        try await type(main, model.vault?.shortId ?? "", 0, as: "the vault's ID")
        try await press(main, "Remove from This Mac")
        try await see(main, "cannot look whether the vault's files are still there. Nothing was removed", within: 60)
        try step(main, "the vault stays", model.vaults.count == 1 && model.googleSignedOut)
        try await press(main, "Google Account Gone for Good?")
        try await see(main, "If the Google account still exists, cancel and sign in first")
        try step(main, "the page does not say that LockTight looks first", !(await main.shows("it stops if", within: 1)))
        try await type(main, model.vault?.shortId ?? "", as: "the vault's ID")
        try await press(main, "Remove from This Mac")
        try await see(main, "Some files are only on this Mac", within: 60)
        try await press(main, "Remove Without Saving")
        try await see(main, "Connect Google Drive", within: 60)
        let here = try files.contentsOfDirectory(atPath: home.appendingPathComponent("vaults").path)
        try step(main, "nothing of the five vaults is left on this Mac", here.isEmpty)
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

        print("== What this Mac keeps about the backup is damaged")
        func onDisk() -> [String] { (files.enumerator(atPath: disk.path)?.compactMap { $0 as? String } ?? []).sorted() }
        let before = onDisk()
        let record = folder(t, "home/backups/main")
        for n in ["backup.json", "backup.copy"] { try Data("{}".utf8).write(to: record.appendingPathComponent(n)) }
        let later = AppModel(settings: model.settings) // the app was started again
        await later.start()
        let page = Hands("Backups again", BackupsWindow().environment(later), size: NSSize(width: 760, height: 720))
        try await see(page, "LockTight cannot read this backup's settings")
        try step(page, "the menu bar says so", later.backups.menuLine == "Backups have stopped and need you")
        try await press(page, "Try Again")
        try await see(page, "LockTight cannot read this backup's settings")
        try await press(page, "Set Up a New Backup…")
        try await press(page, "Forget the Damaged One")
        try await see(page, "Set Up Backup")
        try step(page, "what the backup had made is still there", !before.isEmpty && onDisk() == before)
    }

    /// Looking after a backup: a key file with a passphrase, what is skipped and when it runs, a
    /// new key, kept versions, and the two ways to end a backup.
    static func careStory(_ model: AppModel, _ t: URL) async throws {
        let files = FileManager.default
        let src = folder(t, "src/Papers"), more = folder(t, "src/More"), disk = folder(t, "disk")
        for n in ["a", "b"] { write(src.appendingPathComponent("\(n).bin"), 300_000) }
        write(more.appendingPathComponent("c.bin"), 100_000)
        write(more.appendingPathComponent("c.tmp"), 1000)
        await model.start()
        let main = Hands("Backups", BackupsWindow().environment(model), size: NSSize(width: 760, height: 720))
        let pass = "Key-File-Passphrase!", newPass = "Second-Key-Passphrase!"
        func onDisk() -> [String] {
            (files.enumerator(atPath: disk.path)?.compactMap { $0 as? String } ?? []).filter { !$0.contains("LockTight/Trash") }.sorted()
        }
        /// Move the key file that was just made to the "USB drive".
        func toUSB(_ from: URL, _ name: String) throws -> URL {
            let made = try files.contentsOfDirectory(at: from, includingPropertiesForKeys: nil)
                .filter { !$0.lastPathComponent.hasPrefix(".") }
            try step(main, "one key file was saved", made.count == 1)
            let to = folder(t, "usb").appendingPathComponent(name)
            try files.moveItem(at: made[0], to: to)
            return to
        }
        func check(_ key: URL, _ passphrase: String) async throws {
            Hands.picks = [key]
            try await press(main, "Verify Key File…", within: 30)
            try await see(main, "This key file has a passphrase")
            try await type(main, "Not-The-Passphrase!", as: "a wrong passphrase")
            try await press(main, "Check Key File")
            try await see(main, "wrong passphrase", within: 30)
            try await type(main, passphrase, as: "the key file's passphrase")
            try await press(main, "Check Key File")
            try await see(main, "Key file checked", within: 30)
        }
        func run(_ versions: Int) async throws {
            let before = model.backups.status?.lastRun?.startedAt
            try await press(main, "Back Up Now")
            _ = await wait("the backup to end", timeout: 60) {
                !model.backups.running && model.backups.status?.lastRun?.startedAt != before
            }
            let s = model.backups.status
            try step(main, "the backup finished (\(s?.versions.count ?? 0) versions): \(model.backups.lastReport?.summary ?? "no report")",
                     s?.lastRun?.ok == true && s?.versions.count == versions)
        }
        func setUp(_ from: [URL], _ keys: URL, _ passphrase: String?) async throws {
            try await press(main, "Remove") // Documents, which it offers first
            Hands.picks = from
            try await press(main, "Add Folder…")
            try await press(main, "A folder on a disk")
            Hands.picks = [disk]
            try await press(main, "Choose…")
            Hands.picks = [keys]
            try await press(main, "Change…")
            try await see(main, keys.path)
            if let passphrase {
                try await press(main, "Also protect the key file with a passphrase")
                try await type(main, "short", 0, as: "a passphrase that is too weak")
                try await type(main, "short", 1, as: "it again")
                try step(main, "Set Up Backup cannot be pressed", !(await main.press("Set Up Backup", within: 1)))
                try await type(main, passphrase, 0, as: "a good one")
                try await type(main, passphrase, 1, as: "it again")
            }
            try await press(main, "Set Up Backup")
            try await see(main, "Before the first backup: put the key file somewhere safe", within: 60)
        }

        print("== A key file with a passphrase")
        let keys = folder(t, "keys")
        try await setUp([src], keys, pass)
        let key = try toUSB(keys, "first key.txt")
        Hands.picks = [key]
        try await press(main, "Verify Key File…")
        try await see(main, "This key file has a passphrase")
        try await press(main, "Cancel")
        try step(main, "no backup before the key file is checked", !(await main.press("Back Up Now", within: 1)))
        try await check(key, pass)

        print("== What is backed up, and when")
        Hands.picks = [more]
        try await press(main, "Add Folder…")
        try await see(main, more.path)
        try await type(main, "*.tmp", as: "a name to skip")
        try await press(main, "Add", nth: 1)
        _ = await wait("the skipped name") { model.backups.status?.excludes.contains("*.tmp") == true }
        try step(main, "*.tmp is skipped", model.backups.status?.excludes.contains("*.tmp") == true)
        try await pick(main, "Daily (at 3:00)")
        _ = await wait("the schedule") { model.backups.status?.schedule == "daily" }
        try step(main, "it runs every day now", model.backups.status?.schedule == "daily")
        try await run(1)
        try step(main, "three files, and not the skipped one", model.backups.status?.versions.first?.files == 3)

        print("== Every file is compared")
        try await press(main, "Compare the contents of every file")
        write(src.appendingPathComponent("a.bin"), 200_000)
        try await run(2)

        print("== Keep a version, and let it go")
        try await press(main, "Keep This Version")
        try await see(main, "Kept")
        try await press(main, "Unpin")
        _ = await wait("the version to be let go") { model.backups.status?.versions.contains { $0.pinned } == false }
        try await see(main, "Keep This Version")

        print("== A new key")
        let first = onDisk()
        try await pick(main, "Make a New Backup Key…")
        try await see(main, "Make a new backup key")
        try await press(main, "Cancel")
        try await pick(main, "Make a New Backup Key…")
        let newKeys = folder(t, "new keys")
        Hands.picks = [newKeys]
        try await press(main, "Change…")
        try await press(main, "Also protect the key file with a passphrase")
        try await type(main, newPass, 0, as: "a passphrase")
        try await type(main, newPass, 1, as: "it again")
        try await press(main, "Make a New Key")
        try await see(main, "Before the first backup: put the key file somewhere safe", within: 60)
        try await see(main, "The backup made with your earlier key is still kept")
        try step(main, "the old backup is still there", Set(onDisk()).isSuperset(of: first))
        let key2 = try toUSB(newKeys, "second key.txt")
        try await check(key2, newPass)
        try await run(1)
        try step(main, "the old backup is in the trash", Set(onDisk()).isDisjoint(with: first.filter { $0 != "LockTight" })
            && model.backups.status?.oldBackups?.isEmpty != false)

        print("== Stop backing up")
        let kept = onDisk()
        try await pick(main, "Stop Backing Up This Mac…")
        try await see(main, "Stop backing up this Mac?")
        try await press(main, "Stop Backing Up")
        try await see(main, "Set Up Backup")
        try step(main, "what the backup had made is still there", onDisk() == kept)

        print("== Restore with nothing but the key file")
        let out = folder(t, "restored")
        try await press(main, "Restore from a Backup…")
        try await see(main, "Restore from a backup")
        Hands.picks = [key2]
        try await press(main, "Choose…")
        try await press(main, "A folder on a disk")
        Hands.picks = [disk]
        try await press(main, "Choose…", nth: 1)
        try await press(main, "Show Versions")
        try await see(main, "This key file is protected with a passphrase: type it above", within: 30)
        try await type(main, "Not-The-Passphrase!", as: "a wrong passphrase")
        try await press(main, "Show Versions")
        try await see(main, "wrong passphrase", within: 30)
        try await type(main, newPass, as: "the key file's passphrase")
        try await press(main, "Show Versions")
        try await press(main, "Version 1", within: 30)
        Hands.picks = [out]
        try await press(main, "Change…")
        try await see(main, out.path)
        try await press(main, "Restore")
        try await see(main, "Restored 3 file(s)", within: 60)
        try await press(main, "Done")
        let back = files.enumerator(at: out, includingPropertiesForKeys: nil)?.compactMap { $0 as? URL } ?? []
        for (n, from) in [("a.bin", src), ("b.bin", src), ("c.bin", more)] {
            let got = back.first { $0.lastPathComponent == n }.flatMap { try? Data(contentsOf: $0) }
            try step(main, "\(n) is as it was", got != nil && got == (try? Data(contentsOf: from.appendingPathComponent(n))))
        }

        print("== Delete a backup, next to another one")
        let thirdKeys = folder(t, "third keys")
        try await setUp([src], thirdKeys, nil)
        let key3 = try toUSB(thirdKeys, "third key.txt")
        Hands.picks = [key3]
        try await press(main, "Verify Key File…")
        try await see(main, "Key file checked", within: 30)
        try await run(1)
        try step(main, "both backups are in the folder", Set(onDisk()).isStrictSuperset(of: kept))
        try await pick(main, "Delete This Backup…")
        try await press(main, "Cancel")
        try await pick(main, "Delete This Backup…")
        try await see(main, "Delete this backup?")
        try await see(main, "\(disk.path)/LockTight/Trash. It takes up space until you delete it.")
        try await press(main, "Move Backup to Trash")
        try await see(main, "Moved the backup's", within: 60)
        try step(main, "the trash is a folder that Finder shows",
                 !(try files.contentsOfDirectory(atPath: disk.path + "/LockTight/Trash")).isEmpty)
        try await see(main, "Set Up Backup")
        try step(main, "only that backup is gone", onDisk() == kept)
    }

    /// Change one of this Mac's own records.
    static func change(_ file: URL, _ how: (inout [String: Any]) -> Void) throws {
        var d = try JSONSerialization.jsonObject(with: Data(contentsOf: file)) as? [String: Any] ?? [:]
        how(&d)
        d["sum"] = nil
        try JSONSerialization.data(withJSONObject: d, options: .prettyPrinted).write(to: file)
    }

    /// Take entries out of one of them, as if an older version had written it.
    static func forget(_ keys: [String], in file: URL) throws {
        try change(file) { for k in keys { $0[k] = nil } }
    }

    /// The recovery words: a setup that was cut off, a vault without a record of its kit, new
    /// words for it, and a second vault.
    static func wordsStory(_ model: AppModel, _ t: URL, _ passphrase: String) async throws {
        let files = FileManager.default
        let drive = folder(t, "drive")
        /// Save the kit that is shown, and answer the three questions. Returns its file.
        func keep(_ h: Hands, _ name: String, lookAgain: Bool = false) async throws -> URL {
            try await see(h, "Your Recovery Kit", within: 60)
            let kit = t.appendingPathComponent(name)
            Hands.picks = [kit]
            try await press(h, "Save as Text File…")
            try await press(h, "I've written down")
            try await press(h, "Continue")
            if lookAgain {
                try await press(h, "Show the Words Again")
                try await see(h, "Your Recovery Kit")
                try await press(h, "Continue")
            }
            let words = try RecoveryKit.wordsFromKitText(String(contentsOf: kit, encoding: .utf8))
            let asked = h.dump().components(separatedBy: "Word #").dropFirst().compactMap { Int($0.prefix(while: \.isNumber)) }
            for (i, n) in asked.enumerated() { try await type(h, words[n - 1], i, as: "word \(n)") }
            try await press(h, "Finish")
            return kit
        }
        func create(_ h: Hands, _ name: String) async throws {
            Hands.picks = [drive]
            try await press(h, "Testing without Google Drive")
            try await press(h, "Use a Folder…")
            try await press(h, "Create a New Vault")
            try await type(h, name, 0, as: "a name")
            try await type(h, passphrase, 1, as: "a passphrase")
            try await type(h, passphrase, 2, as: "it again")
            try await press(h, "Create Vault")
            try await see(h, "Your Recovery Kit", within: 60)
        }

        print("== The app is quit before the words are confirmed")
        await model.start()
        try await create(mainWindow(model), "First")
        let again = AppModel(settings: model.settings)
        await again.start()
        let main = Hands("LockTight again", MainWindow().environment(again), size: NSSize(width: 900, height: 620))
        try await see(main, "This vault is not set up yet")
        try await type(main, passphrase, as: "the passphrase")
        try await press(main, "Finish Setting Up")
        let first = try await keep(main, "first.txt", lookAgain: true)
        try await see(main, "What Google Sees", within: 60)
        let src = folder(t, "src")
        func upload(_ n: String) async throws {
            write(src.appendingPathComponent(n), 200_000)
            Hands.picks = [src.appendingPathComponent(n)]
            try await open(main, "Upload")
            try await press(main, "Choose…")
            try await see(main, n)
            try await press(main, "Upload")
            _ = await wait("the job to start", timeout: 3) { again.jobRunning || again.status?.lastJob != nil }
            _ = await wait("the upload to end", timeout: 60) { !again.jobRunning }
            await again.poll()
            try step(main, "\(n) is in the vault", again.status?.lastJob?.ok == true)
        }
        try await upload("one.bin")
        let id = again.vault?.id ?? ""
        let state = t.appendingPathComponent("home/vaults/\(id)/state.json")

        print("== This Mac has no record that anybody has the words")
        try await lock(main)
        try forget(["kit_confirmed"], in: state)
        try await unlock(main, passphrase)
        try await open(main, "Upload")
        try await see(main, "Show LockTight your recovery words once")
        try step(main, "nothing can be uploaded", !(await main.press("Choose…", within: 1)))
        try await press(main, "Enter My Words…")
        try await type(main, "abandon ability able", as: "three words")
        try await see(main, "3 of 24 words")
        try step(main, "too few to check", !(await main.press("Check My Words", within: 1)))
        try await type(main, Array(repeating: "abandon", count: 23).joined(separator: " ") + " art", as: "words of another vault")
        try await press(main, "Check My Words")
        try await see(main, "these words", within: 60)
        Hands.picks = [first]
        try await press(main, "Import Text File…")
        try await press(main, "Check My Words")
        try await see(main, "Your recovery words open this vault", within: 60)
        try await upload("two.bin")

        print("== New words")
        try await lock(main)
        try forget(["kit_confirmed"], in: state)
        try await unlock(main, passphrase)
        try await open(main, "Upload")
        try await press(main, "I Don't Have Them…")
        try await press(main, "Make New Words")
        try await see(main, "Your Recovery Kit", within: 60)
        try await press(main, "Not Now")
        try await see(main, "Show LockTight your recovery words once")
        try await press(main, "I Don't Have Them…")
        try await press(main, "Make New Words")
        let second = try await keep(main, "second.txt")
        try await see(main, "Your new recovery words work", within: 60)
        try await upload("three.bin")
        for (kit, works) in [(first, false), (second, true)] {
            let words = try RecoveryKit.wordsFromKitText(String(contentsOf: kit, encoding: .utf8)).joined(separator: " ")
            let mac = folder(t, "mac \(kit.lastPathComponent)")
            let ok = await tool(passphrase, ["recover", "--backend", "local:\(drive.path)", "--kdf-memory-mib", "8"],
                                home: mac, more: ["RECOVERY_WORDS": words])
            try step(main, "the \(works ? "new" : "earlier") words \(works ? "open" : "do not open") it on another Mac", ok == works)
        }

        print("== A second vault")
        try await lock(main)
        try await press(main, "Create or Recover Another Vault…")
        try await press(main, "Cancel")
        try await see(main, "LockTight is locked")
        try await press(main, "Create or Recover Another Vault…")
        try await create(main, "Second")
        _ = try await keep(main, "other vault.txt")
        try await see(main, "What Google Sees", within: 60)
        try step(main, "the new vault is open", again.vault?.name == "Second" && again.vaults.count == 2)
        try await lock(main)
        try await pick(main, "First (")
        try await unlock(main, passphrase)
        try step(main, "the first one again", again.vault?.id == id)
        try await lock(main)
        let menu = Hands("Menu", MenuContent().environment(again), size: NSSize(width: 340, height: 500))
        try await pick(menu, "Second (")
        try await type(menu, passphrase, as: "the passphrase")
        try await press(menu, "Unlock")
        try await see(main, "What Google Sees", within: 60)
        try step(menu, "the second one is open", again.vault?.name == "Second")
        menu.window.orderOut(nil)
        try step(main, "nothing else is in the project's folder", files.fileExists(atPath: drive.path))
        await again.lockNow()
    }

    /// A backup whose folder has moved, is empty or gone, the backup of an earlier key, and
    /// restoring over files that are there.
    static func placesStory(_ model: AppModel, _ t: URL) async throws {
        let files = FileManager.default
        let src = folder(t, "src/Papers"), disk = folder(t, "disk"), keys = folder(t, "keys"), usb = folder(t, "usb")
        for n in ["a", "b", "c"] { write(src.appendingPathComponent("\(n).bin"), 200_000) }
        await model.start()
        let main = Hands("Backups", BackupsWindow().environment(model), size: NSSize(width: 760, height: 720))
        func run(_ ok: Bool = true) async throws {
            let before = model.backups.status?.lastRun?.startedAt
            try? await Task.sleep(nanoseconds: 1_100_000_000) // runs are told apart by their second
            try await press(main, "Back Up Now")
            _ = await wait("the backup to end", timeout: 60) {
                !model.backups.running && model.backups.status?.lastRun?.startedAt != before
            }
            let r = model.backups.status?.lastRun
            try step(main, "the backup \(ok ? "finished" : "stopped"): \(r?.ok == true ? model.backups.lastReport?.summary ?? "" : r?.message ?? "no report")",
                     r?.ok == ok)
        }
        func verify(_ name: String) async throws {
            let made = try files.contentsOfDirectory(at: keys, includingPropertiesForKeys: nil)
                .filter { !$0.lastPathComponent.hasPrefix(".") }
            try files.moveItem(at: made[0], to: usb.appendingPathComponent(name))
            Hands.picks = [usb.appendingPathComponent(name)]
            try await press(main, "Verify Key File…", within: 30)
            try await see(main, "Key file checked", within: 30)
        }
        try await press(main, "Remove")
        Hands.picks = [src]
        try await press(main, "Add Folder…")
        try await press(main, "A folder on a disk")
        Hands.picks = [disk]
        try await press(main, "Choose…")
        Hands.picks = [keys]
        try await press(main, "Change…")
        try await see(main, keys.path)
        try await press(main, "Set Up Backup")
        try await see(main, "Before the first backup", within: 60)
        try await verify("first.txt")
        try await run()

        print("== The folder was moved")
        let moved = t.appendingPathComponent("moved disk")
        try files.moveItem(at: disk, to: moved)
        try await run(false)
        try await see(main, "The backup's folder is not there")
        try step(main, "no new folder was made in its place", !files.fileExists(atPath: disk.path))
        try change(t.appendingPathComponent("home/backups/main/backup.json")) {
            $0["last_success_at"] = Int(Date().timeIntervalSince1970) - 20 * 86_400
        }
        let later = AppModel(settings: model.settings)
        await later.start()
        _ = await wait("the reminder", timeout: 30) { Notifier.last.hasPrefix("No backup for 20 days") }
        try step(main, "20 days without a backup are told: \(Notifier.last)", Notifier.last.hasPrefix("No backup for 20 days: The scheduled backup waits"))
        Hands.picks = [folder(t, "some other folder")]
        try await press(main, "Choose Where It Is Now…")
        try await see(main, "The backup's folder is not there")
        Hands.picks = [moved]
        try await press(main, "Choose Where It Is Now…")
        try await see(main, "This backup is now kept in", within: 30)
        write(src.appendingPathComponent("a.bin"), 210_000)
        try await run()

        print("== The folder is empty")
        let aside = t.appendingPathComponent("aside")
        try files.moveItem(at: moved.appendingPathComponent("LockTight"), to: aside)
        try await run(false)
        try await see(main, "There is no LockTight folder in")
        // A temporary folder can have two names, with and without /private.
        try await see(main, "\(moved.path). If it is on a disk or a server, connect that")
        _ = folder(moved, "LockTight")
        try await run(false)
        try await see(main, "This backup is not in its folder")
        let fresh = folder(t, "new disk")
        Hands.picks = [fresh]
        try await press(main, "Start Again in an Empty Folder…")
        try await see(main, "Begin a new backup?")
        try await press(main, "Cancel")
        Hands.picks = [fresh]
        try await press(main, "Start Again in an Empty Folder…")
        try await press(main, "Begin a New Backup")
        try await see(main, "A new backup begins in", within: 30)
        try await run()

        print("== Which version is kept")
        write(src.appendingPathComponent("a.bin"), 220_000)
        try await run()
        try await press(main, "Keep This Version")
        try await see(main, "Kept")
        write(src.appendingPathComponent("a.bin"), 230_000)
        try await run()
        write(src.appendingPathComponent("a.bin"), 240_000)
        try await run()
        let pinned = model.backups.status?.versions.first { $0.pinned }?.version
        try await press(main, "Keep This One Instead")
        _ = await wait("the other version to be kept") {
            model.backups.status?.versions.first { $0.pinned }.map { $0.version != pinned } == true
        }
        try step(main, "another version is kept now", model.backups.status?.versions.filter(\.pinned).count == 1)

        print("== Restore over files that are there")
        let out = folder(t, "restored")
        func restore(_ replace: Bool) async throws {
            try await press(main, "Restore Files…")
            Hands.picks = [usb.appendingPathComponent("first.txt")]
            try await press(main, "Choose…")
            try await press(main, "Show Versions")
            try await see(main, "Restore into", within: 60)
            Hands.picks = [out]
            try await press(main, "Change…")
            try await see(main, out.path)
            if replace { try await press(main, "Replace files that already exist there") }
            try await press(main, "Restore")
            if replace { try await press(main, "Replace with Version") }
            try await see(main, "Restored ", within: 60)
        }
        try await restore(false)
        try await see(main, "Restored 3 file(s)")
        try await press(main, "Done")
        guard let copy = files.enumerator(at: out, includingPropertiesForKeys: nil)?.compactMap({ $0 as? URL })
            .first(where: { $0.lastPathComponent == "a.bin" }) else { throw Stop() }
        try Data("changed since".utf8).write(to: copy)
        try await restore(false)
        try await see(main, "already existed and were kept")
        try await press(main, "Done")
        try step(main, "the changed file is untouched", (try? Data(contentsOf: copy)) == Data("changed since".utf8))
        try await restore(true)
        try await press(main, "Done")
        try step(main, "the changed file is replaced", (try? Data(contentsOf: copy)) == (try? Data(contentsOf: src.appendingPathComponent("a.bin"))))

        print("== The backup of an earlier key has files that are nowhere else")
        try await pick(main, "Make a New Backup Key…")
        Hands.picks = [keys]
        try await press(main, "Change…")
        try await press(main, "Make a New Key")
        try await see(main, "New key saved", within: 60)
        try files.removeItem(at: src.appendingPathComponent("c.bin"))
        try await verify("second.txt")
        try await run()
        try await see(main, "The backup made with your earlier key is still kept")
        try await press(main, "Give Up the Old Backup…")
        try await see(main, "c.bin")
        try await press(main, "Cancel")
        try await see(main, "The backup made with your earlier key is still kept")
        try await press(main, "Give Up the Old Backup…")
        try await press(main, "Move Old Backup to Trash")
        try await see(main, "The old backup is in the trash", within: 60)
        try step(main, "it is not shown any more", !main.dump().contains("The backup made with your earlier key"))
        write(src.appendingPathComponent("a.bin"), 250_000)
        try await run()
    }

    /// Finder edits that are held back until somebody decides, and an upload that did not finish.
    static func heldStory(_ model: AppModel, _ t: URL, _ passphrase: String) async throws {
        let files = FileManager.default
        let drive = folder(t, "drive"), src = folder(t, "src"), store = drive.appendingPathComponent("LockTight")
        for n in ["one", "two", "three"] { write(src.appendingPathComponent("\(n).bin"), 300_000) }
        func put(_ n: String) async -> Bool { await tool(passphrase, ["put", src.appendingPathComponent(n).path, "-y"]) }
        func stage(_ n: String, _ more: [String] = []) async -> Bool {
            await tool(passphrase, ["test-stage", n, "--size", "100KiB"] + more)
        }
        let made = await makeVault(t, drive, passphrase)
        await model.start()
        let main = mainWindow(model)
        try step(main, "a vault", made)

        print("== Two files were cut short, as after a crash")
        var ok = await stage("draft.bin")
        ok = await stage("notes.bin") && ok
        let id = model.vault?.id ?? ""
        let stageDir = t.appendingPathComponent("home/vaults/\(id)/stage"), contents = stageDir.appendingPathComponent("data")
        for n in try files.contentsOfDirectory(atPath: contents.path) {
            try FileHandle(forWritingTo: contents.appendingPathComponent(n)).truncate(atOffset: 60_000)
        }
        try step(main, "two files with a part missing", ok)
        try await unlock(main, passphrase)
        try await open(main, "Finder Changes")
        try await see(main, "2 Finder edits are held back")
        try await press(main, "Discard My Edit…")
        try await press(main, "Cancel")
        try await see(main, "2 Finder edits are held back")
        try await press(main, "Discard My Edit…")
        try await press(main, "Discard My Edit")
        try await see(main, "One Finder edit is held back")
        try await press(main, "Keep What Is Left")
        try await press(main, "Upload These Changes")
        try await jobEnds(main, model, "the kept one is uploaded")
        try await see(main, "No changes to upload")
        try await lock(main)

        print("== The vault got another file of the same name meanwhile")
        ok = await stage("one.bin")
        ok = await stage("two.bin") && ok
        ok = await put("one.bin") && ok
        ok = await put("two.bin") && ok
        try step(main, "two files that differ from the vault's", ok)
        try await unlock(main, passphrase)
        try await open(main, "Finder Changes")
        try await see(main, "2 Finder edits are held back")
        try await press(main, "Replace with Mine")
        try await see(main, "One Finder edit is held back")
        try await press(main, "Discard My Edit…")
        try await press(main, "Discard My Edit")
        _ = await wait("no edit to be held back") { !main.dump().contains("held back") }
        try await press(main, "Upload These Changes")
        try await see(main, "Replace or delete files in the vault?")
        try await press(main, "Upload")
        try await jobEnds(main, model, "the replacement is uploaded")
        try await lock(main)
        let got = folder(t, "got")
        ok = await tool(passphrase, ["get", "/two.bin", got.appendingPathComponent("two.bin").path])
        try step(main, "the discarded one left the vault's file alone",
                 ok && (try? Data(contentsOf: got.appendingPathComponent("two.bin"))) == (try? Data(contentsOf: src.appendingPathComponent("two.bin"))))
        ok = await tool(passphrase, ["get", "/one.bin", got.appendingPathComponent("one.bin").path])
        try step(main, "the other one is replaced",
                 ok && (try? Data(contentsOf: got.appendingPathComponent("one.bin")))?.count == 100 << 10)

        print("== The list of Finder changes is damaged")
        ok = await stage("lost name.bin")
        for n in try files.contentsOfDirectory(atPath: stageDir.path) where n.hasPrefix("stage.") && n != "stage.damaged" {
            try Data("not a database".utf8).write(to: stageDir.appendingPathComponent(n))
        }
        try step(main, "one more file, and a damaged list", ok)
        for keep in [false, true] {
            try await unlock(main, passphrase)
            try await open(main, "Finder Changes")
            try await see(main, "Recovered Files")
            if !keep {
                try await see(main, "What happened")
                try await press(main, "OK")
                try await press(main, "Delete the Files…")
                try await press(main, "Cancel")
                try await lock(main)
            }
        }
        try await press(main, "Keep the Folder")
        try await press(main, "Upload These Changes")
        try await jobEnds(main, model, "the recovered file is uploaded")
        try await lock(main)

        print("== An upload that did not finish")
        let state = t.appendingPathComponent("home/vaults/\(id)/state.json")
        let before = try Data(contentsOf: state), old = Set(try files.contentsOfDirectory(atPath: store.path))
        try step(main, "a file was uploaded", await put("three.bin"))
        // As if this Mac had stopped before the new file list was on Drive.
        try before.write(to: state)
        for n in try files.contentsOfDirectory(atPath: store.path) where !old.contains(n) {
            let u = store.appendingPathComponent(n)
            if try u.resourceValues(forKeys: [.fileSizeKey]).fileSize == 1 << 20 { try files.removeItem(at: u) }
        }
        try await unlock(main, passphrase)
        try await see(main, "An earlier upload did not finish")
        try await press(main, "Review and Resume…")
        try await see(main, "Resume the unfinished upload?")
        try await see(main, "three.bin", within: 30)
        try await press(main, "Cancel")
        try await press(main, "Review and Resume…")
        try await press(main, "Resume Upload", within: 30)
        try await jobEnds(main, model, "the upload is finished")
        _ = await wait("the notice to go") { !main.dump().contains("An earlier upload did not finish") }
        try step(main, "nothing is left to finish", !main.dump().contains("An earlier upload did not finish"))
        try await open(main, "Check & Repair")
        try await press(main, "Full Check…")
        try await press(main, "Start Check")
        try await see(main, "Everything checked is intact: 5 files verified", within: 60)
    }

    /// Checks and Clean Up with their options, parity, and the settings window.
    static func upkeepStory(_ model: AppModel, _ t: URL, _ passphrase: String) async throws {
        let drive = folder(t, "drive"), src = folder(t, "src")
        for i in 0..<6 { write(src.appendingPathComponent("f\(i).bin"), 3_500_000) }
        let made = await makeVault(t, drive, passphrase)
        let filled = await tool(passphrase, ["put", src.path, "--to", "/", "-y"])
        await model.start()
        let main = mainWindow(model)
        try step(main, "a vault with six files", made && filled)
        try await unlock(main, passphrase)

        print("== A quick check")
        try await open(main, "Check & Repair")
        try await press(main, "Quick check: a random 5% of blobs")
        try await press(main, "Full Check…")
        try await see(main, "This downloads")
        try await press(main, "Cancel")
        try await press(main, "Full Check…")
        try await press(main, "Start Check")
        try await see(main, "(sample)", within: 60)

        print("== A slow Full Check that is paused, and continued")
        try await press(main, "Quick check: a random 5% of blobs") // off again
        try await press(main, "Full Check…")
        try await pick(main, "1 MB/s")
        try await press(main, "Start Check")
        _ = await wait("the check to have done something", timeout: 30) { (model.job?.bytesDownloaded ?? 0) > 2_000_000 }
        try await press(main, "Pause")
        try await see(main, "Paused after", within: 60)
        try await press(main, "Quick check: a random 5% of blobs")
        try await press(main, "Full Check…")
        try await see(main, "paused") // starting this one would lose the other
        try await press(main, "Cancel")
        try await press(main, "Quick check: a random 5% of blobs")
        try await press(main, "Full Check…")
        try await see(main, "Continue Check")
        try await see(main, "Start Over")
        try await pick(main, "No limit")
        try await press(main, "Continue Check")
        try await see(main, "Everything checked is intact: 6 files verified", within: 60)

        print("== Clean Up with its options")
        try await lock(main)
        for n in ["f0.bin", "f1.bin"] {
            try step(main, "deleted \(n) outside the app", await tool(passphrase, ["rm", "/src/\(n)", "-y"]))
        }
        try await unlock(main, passphrase)
        try await open(main, "Clean Up")
        try await pick(main, "Files deleted more than 7 days ago")
        try await press(main, "Also repack blobs that are mostly empty or have no parity")
        try await press(main, "Preview Clean Up…")
        try await see(main, "Nothing to clean up right now", within: 30)
        try await press(main, "Done")
        try await pick(main, "All deleted files")
        try await press(main, "Preview Clean Up…")
        try await see(main, "2 deleted items will be removed for good", within: 30)
        try step(main, "without repacking", !main.dump().contains("Repacks"))
        try await press(main, "Cancel")
        try await press(main, "Also repack blobs that are mostly empty or have no parity")
        try await press(main, "Preview Clean Up…")
        try await see(main, "2 deleted items will be removed for good", within: 30)
        try await press(main, "Clean Up")
        try await press(main, "Clean Up")
        try await jobEnds(main, model, "the clean-up ends")
        try await open(main, "Recently Deleted")
        try await see(main, "Nothing to restore")

        print("== Parity")
        try await open(main, "Account & Security")
        try await pick(main, "20+2: 2 damaged blobs per 20 (10% extra)")
        try await see(main, "Applies to blobs uploaded from now on")
        try await press(main, "Revert")
        try step(main, "nothing is to apply any more", !(await main.press("Apply", within: 1)))
        try await pick(main, "20+2: 2 damaged blobs per 20 (10% extra)")
        try await press(main, "Apply")
        _ = await wait("the new parity") { !main.dump().contains("Applies to blobs") }
        try await open(main, "Overview")
        try await open(main, "Account & Security")
        try await see(main, "20+2")

        print("== Opening at login")
        model.settings.autoUploadEnabled = true
        try await open(main, "Overview")
        try await see(main, "Open LockTight when you log in?")
        try await press(main, "No Thanks")
        try step(main, "it is not asked again", !main.dump().contains("Open LockTight when you log in?")
                 && model.settings.askedAboutLogin && model.login.state == .off)
        model.settings.askedAboutLogin = false
        try await see(main, "Open LockTight when you log in?")
        try await press(main, "Open at Login")
        try step(main, "it opens at login", !main.dump().contains("Open LockTight when you log in?") && model.login.state == .on)

        print("== The settings window")
        let general = Hands("General", GeneralSettings().environment(model), size: NSSize(width: 560, height: 700))
        try await press(general, "Open LockTight when you log in")
        try step(general, "no longer at login", model.login.state == .off)
        model.settings.autoUploadEnabled = false
        let saved = t.appendingPathComponent("report.txt")
        Hands.picks = [saved]
        try await press(general, "Save Problem Report…")
        try await see(general, "Saved")
        let report = (try? String(contentsOf: saved, encoding: .utf8)) ?? ""
        let names = [model.vault?.id, model.vault?.name, model.vault.map { String($0.id.prefix(8)) }, NSUserName(), t.lastPathComponent,
                     model.mountpoint, "/Users/", ".bin", "drive/"].compactMap { $0 }.filter { !$0.isEmpty }
        try step(general, "the report says what is known here", report.contains("Vault version") && report.contains("Last job")
                 && report.contains("1 in folders") && report.contains(" LockTight "))
        try step(general, "and no names: \(names.filter { report.contains($0) })", !names.contains { report.contains($0) })
        try await pick(general, "4 hours")
        try step(general, "it locks after 4 hours", model.settings.autoLockMinutes == 240)
        for (label, value) in [("Stay unlocked", SleepLock.never), ("Lock, but let what is running finish first", .afterJob)] {
            try await pick(general, label)
            try step(general, "asleep: \(label)", model.settings.onSleep == value)
        }
        general.window.orderOut(nil)
        let speed = Hands("Performance", PerformanceSettings().environment(model), size: NSSize(width: 560, height: 560))
        try await pick(speed, InternetMode.slow.title)
        _ = await wait("the slow mode") { model.settings.internetMode == .slow }
        await model.poll()
        try step(speed, "the vault uses the slow mode", model.status?.mode == InternetMode.slow.rawValue)
        try await pick(speed, "25 GB")
        try step(speed, "the cache may be larger", model.settings.ssdCache == 25 << 30)
        try await press(speed, "Show .zip files as folders")
        try await press(speed, "Run Full Checks on phone hotspots")
        try await press(speed, "Clear Cache")
        speed.window.orderOut(nil)
        let uploads = Hands("Uploads", Form { AutoUploadSettings() }.formStyle(.grouped).environment(model),
                            size: NSSize(width: 560, height: 760))
        try step(uploads, "automatic uploads are off", !uploads.dump().contains("Every") && !model.settings.autoUploadEnabled)
        try await press(uploads, "Upload Finder changes automatically")
        try await see(uploads, "Next upload")
        try await see(uploads, "Automatic uploads run only while LockTight is open")
        try await press(uploads, "Open at Login")
        try step(uploads, "the hint is gone", model.login.state == .on && !uploads.dump().contains("run only while"))
        for c in AutoUploadSchedule.choices.suffix(2) {
            try await pick(uploads, c.label)
            try step(uploads, "it uploads every \(c.label)", model.settings.autoUploadChoice == c)
        }
        try await press(uploads, "Also on phone hotspots and in Low Data Mode")
        uploads.window.orderOut(nil)

        print("== Everything is still fine")
        try await open(main, "Check & Repair")
        try await press(main, "Full Check…")
        try await press(main, "Start Check")
        try await see(main, "Everything checked is intact: 4 files verified", within: 60)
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
        try await see(main, "LockTight/Trash. It takes up space until you delete it.")
        try step(main, "it waits for the vault's ID", !(await main.press("Delete Vault", within: 1)))
        try await type(main, model.vault?.shortId ?? "", 0, as: "the vault's ID")
        try await type(main, newPass, 1, as: "the passphrase")
        try await press(main, "Delete Vault")
        try await see(main, "Connect Google Drive", within: 60)
        let left = try files.contentsOfDirectory(atPath: store.path).filter { !$0.hasPrefix(".") && $0 != "Trash" }
        try step(main, "nothing of the vault is left in the folder", left.isEmpty)
    }
}
#endif
