import AppKit
import LockTightKit

/// `LockTight --selftest`: drives the app's own model (unlock, live status, lock) without any
/// window, against the vault in `$LOCKTIGHT_HOME`. The passphrase is read from stdin.
/// Use `$LOCKTIGHT_MOUNTPOINT` and `LOCKTIGHT_NOBROWSE=1` to keep the test mount out of the
/// way. Exits 0 when every step passes. scripts/app-selftest.sh sets all of this up.
@MainActor
enum SelfTest {
    static func run() -> Never {
        guard ProcessInfo.processInfo.environment["LOCKTIGHT_HOME"] != nil,
              ProcessInfo.processInfo.environment["LOCKTIGHT_MOUNTPOINT"] != nil
        else {
            print("selftest: set LOCKTIGHT_HOME and LOCKTIGHT_MOUNTPOINT (see scripts/app-selftest.sh)")
            exit(2)
        }
        let passphrase = readLine() ?? ""
        setvbuf(stdout, nil, _IOLBF, 0) // show each step at once, also in a log
        _ = NSApplication.shared
        let gui = ProcessInfo.processInfo.environment["LOCKTIGHT_SELFTEST"] == "gui"
        NSApp.setActivationPolicy(gui ? .accessory : .prohibited)
        Task { @MainActor in
            let ok = switch ProcessInfo.processInfo.environment["LOCKTIGHT_SELFTEST"] {
            case "upload": await uploadSteps(passphrase: passphrase)
            case "signin": await signInSteps(passphrase: passphrase)
            #if DEBUG
            case "gui": await guiSteps(passphrase: passphrase)
            #endif
            default: await steps(passphrase: passphrase)
            }
            exit(ok ? 0 : 1)
        }
        if gui { NSApp.run() }
        // Keep the main thread running the main queue, as the app does.
        while true {
            RunLoop.main.run(until: .distantFuture)
        }
    }

    static var failures = 0

    static func check(_ ok: Bool, _ what: String) {
        print(ok ? "ok: \(what)" : "FAIL: \(what)")
        if !ok { failures += 1 }
    }

    static func wait(_ what: String, timeout: TimeInterval = 60, _ cond: () -> Bool) async -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if cond() { return true }
            try? await Task.sleep(nanoseconds: 100_000_000)
        }
        print("FAIL: timed out waiting for \(what)")
        failures += 1
        return false
    }

    static func steps(passphrase: String) async -> Bool {
        let defaults = UserDefaults(suiteName: "locktight-selftest-\(getpid())")!
        // A schedule set long ago, so an upload time has already passed.
        defaults.set(1000.0, forKey: "autoUploadConfiguredAt")
        let model = AppModel(settings: AppSettings(defaults: defaults))
        defer { defaults.removePersistentDomain(forName: "locktight-selftest-\(getpid())") }

        await model.start()
        check(model.phase == .locked, "starts locked with the vault listed (phase \(model.phase))")
        check(model.vault != nil, "finds the vault")

        // A wrong passphrase: stays locked and says why.
        await model.unlock(passphrase: passphrase + "-wrong")
        _ = await wait("the wrong passphrase to be refused") { model.phase == .locked && model.banner != nil }
        check(model.banner?.isError == true && (model.banner?.text.contains("passphrase") ?? false),
              "a wrong passphrase is refused with a clear message: \(model.banner?.text ?? "none")")
        model.banner = nil

        // Unlock.
        await model.unlock(passphrase: passphrase)
        guard await wait("unlocking", { model.phase == .unlocked }) else { return false }
        // The mount says where the folder really is; a temporary folder is behind a link.
        let real = { (p: String) in URL(fileURLWithPath: p).resolvingSymlinksInPath().path }
        check(model.mountpoint.map(real) == real(model.settings.mountURL.path), "mounted at \(model.mountpoint ?? "?")")
        _ = await wait("the first status") { model.status != nil }
        check(model.status?.stagedItems == 0, "live status arrives (version \(model.status?.vaultVersion ?? 0))")
        check(model.autoLockDeadline != nil, "the auto-lock timer runs")

        // Mode switch goes through the socket and comes back in the status.
        await model.setMode(.slow)
        check(model.status?.isSlow == true, "Slow Internet mode applies live")
        await model.setMode(.fast)
        check(model.status?.internetMode == .fast && model.status?.downloadsAtOnce == 16,
              "Fast mode applies live (16 downloads at a time)")
        await model.setMode(.normal)

        // A break in automatic uploads: a due upload time waits, and runs when the break ends.
        // (Nothing is staged here, so "runs" means it finds nothing to do and is marked done.)
        let old = Date(timeIntervalSince1970: 1)
        model.pauseAutoUploads(.untilResumed)
        model.settings.autoUploadHandledThrough = old
        await model.poll()
        check(model.autoUploadDue && model.settings.autoUploadHandledThrough == old,
              "a due automatic upload waits during a pause (\(model.autoUploadLine))")
        model.resumeAutoUploads()
        check(!model.autoUploadsPaused && !model.autoUploadDue, "and runs when it ends")
        model.settings.autoUploadsPausedUntil = Date().addingTimeInterval(-1)
        await model.poll()
        check(model.settings.autoUploadsPausedUntil == nil, "a pause ends by itself when its time is up")

        // Lock, as when the Mac goes to sleep: the vault's process is gone before macOS goes on.
        let vaultProcess = model.daemon?.pid ?? 0
        model.macWillSleep()
        check(vaultProcess > 0 && kill(vaultProcess, 0) != 0, "locked before the Mac sleeps")
        _ = await wait("locking") { model.phase == .locked }
        check(model.phase == .locked, "locks")
        check(model.status == nil && model.mountpoint == nil, "forgets the mount when locked")
        let vaults = try? await model.cli?.json(VaultsReply.self, ["vaults"]).vaults
        check(vaults?.first?.mounted == nil, "the mount is gone")

        await sleepWithTerminalVault(defaults: defaults, passphrase: passphrase)
        await secondVault(model, passphrase: passphrase)
        await olderVault(model, passphrase: passphrase)
        await cutOffSetup(defaults: defaults, passphrase: passphrase)
        print(failures == 0 ? "PASS: app self-test" : "FAIL: \(failures) step(s) failed")
        return failures == 0
    }

    /// The Mac goes to sleep while a vault is open that Terminal unlocked, first when its process
    /// answers and then when it hangs. LockTight may only say "locked" once that process is gone.
    static func sleepWithTerminalVault(defaults: UserDefaults, passphrase: String) async {
        let env = ProcessInfo.processInfo.environment
        guard let cli = CLI.locate(), let at = env["LOCKTIGHT_MOUNTPOINT"] else { return }
        for hangs in [false, true] {
            let what = hangs ? "a Terminal vault whose process hangs" : "a Terminal vault"
            let p = Process()
            p.executableURL = cli
            p.arguments = ["--stdin-secrets", "mount", "--at", at, "--nobrowse"]
            p.environment = env
            let input = Pipe()
            p.standardInput = input
            p.standardOutput = FileHandle.nullDevice
            p.standardError = FileHandle.nullDevice
            do { try p.run() } catch { check(false, "\(what) opens: \(error)"); return }
            try? input.fileHandleForWriting.write(contentsOf: Data("PASSPHRASE=\(passphrase)\n\n".utf8))
            defer {
                kill(p.processIdentifier, SIGCONT)
                p.terminate()
                p.waitUntilExit()
            }
            let model = AppModel(settings: AppSettings(defaults: defaults))
            model.sleepLockLimit = 3
            await model.start()
            let until = Date().addingTimeInterval(30)
            while model.phase != .unlocked, p.isRunning, Date() < until {
                try? await Task.sleep(nanoseconds: 300_000_000)
                await model.refreshVaults()
            }
            guard model.phase == .unlocked else { check(false, "the app shows \(what)"); return }
            if hangs { kill(p.processIdentifier, SIGSTOP) }
            model.macWillSleep()
            let running = p.isRunning && kill(p.processIdentifier, 0) == 0
            if !hangs {
                check(!running, "\(what) is closed before the Mac sleeps")
                _ = await wait("the app to notice", timeout: 10) { model.phase == .locked }
                continue
            }
            check(running && model.phase == .locking && model.lockProblem != nil && !model.vaults.isEmpty,
                  "\(what) is not shown as locked (\(model.phase))")
            await model.retryLock()
            check(model.phase == .locking && model.lockProblem != nil, "nor after a try that did not help either")
            // It goes on, and the Mac has woken up.
            kill(p.processIdentifier, SIGCONT)
            await model.retryLock()
            check(!p.isRunning && model.phase == .locked && model.lockProblem == nil,
                  "it is shown as locked once the process has ended")
            check(model.banner?.text.contains("later than asked") == true, "and says that this came late")
        }
    }

    /// The app quit after it made a vault and before anyone confirmed the recovery kit. The next
    /// start takes no files, makes new words, and is ready once they are confirmed.
    static func cutOffSetup(defaults: UserDefaults, passphrase: String) async {
        guard let backend = ProcessInfo.processInfo.environment["LOCKTIGHT_SELFTEST_BACKEND3"] else {
            check(false, "the script made a folder for a third vault")
            return
        }
        let quit = AppModel(settings: AppSettings(defaults: defaults))
        await quit.start()
        let lost: InitReply
        do {
            lost = try await quit.createVault(backend: backend, name: "", passphrase: passphrase)
        } catch {
            check(false, "a third vault is made: \(error)")
            return
        }
        // Everything the app had in memory is gone here, the words with it.
        let model = AppModel(settings: AppSettings(defaults: defaults))
        model.settings.selectedVault = lost.vaultId
        await model.start()
        check(model.vault?.id == lost.vaultId && model.vault?.kit == .unfinished,
              "after a restart the vault is still marked as not set up")
        await model.unlock(passphrase: passphrase)
        _ = await wait("the refusal", timeout: 30) { model.phase == .locked }
        check(model.phase == .locked && model.control == nil, "and it does not open for files")

        await model.resumeSetup(passphrase: passphrase)
        guard let resumed = model.resumedSetup else {
            check(false, "the setup goes on with new recovery words")
            return
        }
        check(resumed.kit.vaultId == lost.vaultId && resumed.kit.words != lost.words && resumed.kit.wordList.count == 24,
              "the setup goes on with new recovery words")
        do {
            try await model.confirmKit(resumed.kit, passphrase: resumed.passphrase ?? "")
        } catch {
            check(false, "the new words are confirmed: \(error)")
            return
        }
        do {
            try await model.confirmKit(lost, passphrase: passphrase)
            check(false, "the earlier words are refused after that")
        } catch {
            check(true, "the earlier words are refused after that")
        }
        await model.finishSetup(vaultId: lost.vaultId, passphrase: passphrase)
        guard await wait("the finished vault to unlock", { model.phase == .unlocked }) else { return }
        check(model.vault?.kit == .confirmed && model.resumedSetup == nil && model.status?.needsKit != true, "once confirmed, the vault opens")
        await model.lock()
        _ = await wait("the third vault to lock") { model.phase == .locked }
    }

    /// A vault of a LockTight that did not note down whether the recovery words were confirmed. It
    /// opens, but takes no files until someone enters them, or confirms new ones.
    static func olderVault(_ model: AppModel, passphrase: String) async {
        guard let v = model.vault, let file = ProcessInfo.processInfo.environment["LOCKTIGHT_SELFTEST_KIT1"],
              let text = try? String(contentsOfFile: file, encoding: .utf8),
              let words = try? RecoveryKit.wordsFromKitText(text).joined(separator: " ")
        else {
            check(false, "the script kept the first vault's recovery kit")
            return
        }
        let state = URL(fileURLWithPath: v.dir).appendingPathComponent("state.json")
        func forget() -> Bool {
            guard var j = (try? JSONSerialization.jsonObject(with: Data(contentsOf: state))) as? [String: Any],
                  j.removeValue(forKey: "kit_confirmed") != nil else { return false }
            return (try? JSONSerialization.data(withJSONObject: j).write(to: state)) != nil
        }
        func open() async -> Bool {
            await model.refreshVaults()
            await model.unlock(passphrase: passphrase)
            return await wait("the older vault to unlock") { model.phase == .unlocked && model.status != nil }
        }
        guard forget(), await open() else { check(false, "the older vault opens"); return }
        check(model.vault?.kit == .unknown && model.status?.needsKit == true && model.status?.takesNoFiles == true,
              "a vault of an older version opens and asks for its recovery words")
        do {
            try await model.confirmWords(words.split(separator: " ").reversed().joined(separator: " "))
            check(false, "wrong words are refused")
        } catch {
            check(model.status?.needsKit == true, "wrong words are refused")
        }
        do { try await model.confirmWords(words) } catch { check(false, "the right words are accepted: \(error)") }
        check(model.status?.needsKit == false && model.vault?.kit == .confirmed, "the right words are accepted")
        await model.lock()
        _ = await wait("locking") { model.phase == .locked }

        // Nobody has the words. Locking in the middle leaves nothing on the screen.
        guard forget(), await open() else { check(false, "the older vault opens again"); return }
        await model.newWordsForOpenVault()
        check(model.resumedSetup?.passphrase == nil && model.resumedSetup?.kit.wordList.count == 24
              && model.status?.needsKit == true, "new words are made, and count only once confirmed")
        let new = model.resumedSetup?.kit.words ?? ""
        do { try await model.confirmWords(words) } catch { check(false, "until then the earlier ones still work: \(error)") }
        check(model.status?.needsKit == false, "until then the earlier ones still work")
        do {
            try await model.confirmWords(new)
            check(false, "and the new ones are given up")
        } catch {
            check(true, "and the new ones are given up")
        }
        await model.lock()
        _ = await wait("locking") { model.phase == .locked }
        check(model.resumedSetup == nil, "locking takes the words off the screen")
    }

    /// Recover a second vault from its words on a Mac that already has one, then switch back.
    static func secondVault(_ model: AppModel, passphrase: String) async {
        let env = ProcessInfo.processInfo.environment
        guard let backend = env["LOCKTIGHT_SELFTEST_BACKEND2"], let file = env["LOCKTIGHT_SELFTEST_WORDS2"],
              let text = try? String(contentsOfFile: file, encoding: .utf8)
        else {
            check(false, "the script made a second vault")
            return
        }
        let first = model.vault?.id
        model.addingVault = true
        do {
            try await model.recoverVault(backend: backend, words: RecoveryKit.cleanWords(text), passphrase: passphrase + "2")
        } catch {
            check(false, "a second vault is recovered: \(error)")
            return
        }
        let second = model.settings.selectedVault
        await model.finishSetup(vaultId: second ?? "", passphrase: passphrase + "2")
        guard await wait("the second vault to unlock", { model.phase == .unlocked }) else { return }
        check(model.vaults.count == 2 && model.vault?.id == second && second != first && !model.addingVault,
              "a second vault is recovered from its words and opens")
        await model.lock()
        guard await wait("the second vault to lock", { model.phase == .locked }) else { return }
        // Its passphrase is forgotten. The words set a new one.
        do {
            try await model.recoverVault(backend: backend, words: RecoveryKit.cleanWords(text), passphrase: passphrase + "3")
        } catch {
            check(false, "the words set a new passphrase for a vault that is here: \(error)")
        }
        await model.unlock(passphrase: passphrase + "2")
        _ = await wait("an answer to the forgotten passphrase") { model.phase != .unlocking }
        check(model.phase == .locked && model.vaults.count == 2 && model.vault?.id == second,
              "the forgotten passphrase no longer works, and there is still one vault of each")
        await model.unlock(passphrase: passphrase + "3")
        guard await wait("the second vault to unlock again", { model.phase == .unlocked }) else { return }
        check(model.vault?.id == second, "the words set a new passphrase for a vault that is here")
        await model.lock()
        guard await wait("the second vault to lock again", { model.phase == .locked }) else { return }
        model.settings.selectedVault = first
        await model.unlock(passphrase: passphrase)
        guard await wait("the first vault to unlock", { model.phase == .unlocked }) else { return }
        check(model.vault?.id == first, "switching back opens the first vault with its own passphrase")
        await model.lock()
        _ = await wait("the first vault to lock") { model.phase == .locked }
    }

    /// `LOCKTIGHT_SELFTEST=signin`: Google has signed LockTight out, and a Finder change is due for
    /// upload. scripts/app-signin-test.sh stands in for Google, the browser and the storage.
    static func signInSteps(passphrase: String) async -> Bool {
        let env = ProcessInfo.processInfo.environment
        guard let account = env["LOCKTIGHT_SELFTEST_ACCOUNT"], let storage = env["LOCKTIGHT_SELFTEST_STORAGE"] else {
            check(false, "the script set up the stand-ins")
            return false
        }
        let fm = FileManager.default
        func storageWritable(_ yes: Bool) {
            try? fm.setAttributes([.posixPermissions: yes ? 0o700 : 0o500], ofItemAtPath: storage)
        }
        defer { storageWritable(true) }
        let name = "locktight-selftest-\(getpid())"
        let defaults = UserDefaults(suiteName: name)!
        defaults.set(1000.0, forKey: "autoUploadConfiguredAt")
        let model = AppModel(settings: AppSettings(defaults: defaults))
        defer { defaults.removePersistentDomain(forName: name) }

        // macOS keeps the saved sign-in back: nobody is signed out, and the app does not say so.
        if let token = env["LOCKTIGHT_TOKEN_FILE"] {
            try? fm.setAttributes([.posixPermissions: 0], ofItemAtPath: token)
            let first = AppModel(settings: AppSettings(defaults: defaults))
            await first.start()
            let d = await first.driveStatus()
            check(!first.googleSignedOut && d?.signedIn == false && d?.kept?.contains("Always Allow") == true,
                  "a sign-in that macOS keeps back is not called signed out")
            try? fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: token)
        }

        await model.start()
        check(model.googleSignedOut, "the app notices at launch that Google signed it out")
        await model.unlock(passphrase: passphrase)
        guard await wait("unlocking", { model.phase == .unlocked && model.status != nil }) else { return false }
        await model.poll()
        check(model.googleSignedOut && model.autoUploadDue && !model.jobRunning
              && model.autoUploadWaiting?.contains("sign in with Google") == true,
              "a due automatic upload waits for the sign-in and says so")

        // The person picks another Google account in the browser.
        try? "other".write(toFile: account, atomically: true, encoding: .utf8)
        model.signInWithGoogle()
        _ = await wait("the wrong account to be refused", timeout: 30) { model.signInTask == nil }
        check(model.googleSignedOut && model.banner?.isError == true
              && model.banner?.text.contains("account you used before") == true,
              "another Google account is refused with a clear message")

        // The right account, but this upload fails for another reason.
        storageWritable(false)
        try? "mine".write(toFile: account, atomically: true, encoding: .utf8)
        let handled = model.settings.autoUploadHandledThrough
        model.signInWithGoogle()
        _ = await wait("signing in", timeout: 30) { model.signInTask == nil }
        check(!model.googleSignedOut, "signing in from the app works")
        _ = await wait("the upload to fail", timeout: 60) {
            !model.jobRunning && model.autoUploadWaiting?.contains("the last try failed") == true
        }
        check(model.autoUploadDue && model.settings.autoUploadHandledThrough == handled && model.status?.stagedItems ?? 0 > 0,
              "the waiting upload starts by itself; when it fails it stays due and nothing is lost")

        storageWritable(true)
        model.signInWithGoogle()
        _ = await wait("the next try", timeout: 60) { model.status?.stagedItems == 0 && !model.jobRunning && !model.autoUploadDue }
        check(!model.autoUploadDue && model.autoUploadWaiting == nil, "the next try uploads it")
        await model.lock()
        _ = await wait("locking") { model.phase == .locked }
        await unsentSteps(defaults: defaults, passphrase: passphrase)
        print(failures == 0 ? "PASS: sign-in self-test" : "FAIL: \(failures) step(s) failed")
        return failures == 0
    }

    /// A file that its app never finished: the schedule leaves it out and says so, and Delete Vault
    /// asks about it before anything is deleted.
    static func unsentSteps(defaults: UserDefaults, passphrase: String) async {
        // Opened again: the app that just uploaded waits a while before it tries again.
        let model = AppModel(settings: AppSettings(defaults: defaults))
        await model.start()
        guard let v = model.vault, let cli = model.cli else { check(false, "the vault is still there"); return }
        let size = 100 * 1024
        let staged = try? await cli.run(["test-stage", "unfinished.bin", "--size", "100KiB", "--unclosed"], vault: v.id,
                                        secrets: ["PASSPHRASE": passphrase])
        guard staged?.status == 0 else { check(false, "a file is staged: \(staged?.errorMessage ?? "")"); return }
        model.settings.autoUploadHandledThrough = Date(timeIntervalSince1970: 1000)
        await model.unlock(passphrase: passphrase)
        guard await wait("unlocking", { model.phase == .unlocked && model.status != nil }) else { return }
        let version = model.status?.vaultVersion
        _ = await wait("the scheduled upload to look", timeout: 40) { model.autoUploadHeld }
        check(model.autoUploadWaiting?.contains("unfinished.bin") == true && !model.autoUploadDue
              && model.status?.vaultVersion == version && model.status?.stagedItems == 1,
              "a scheduled upload leaves an unfinished file out and says so (\(model.autoUploadWaiting ?? "nothing said"))")
        await model.lock()
        guard await wait("locking", { model.phase == .locked }) else { return }

        await model.remove(Removal(.delete, v, passphrase: passphrase))
        var left: OnlyHereReply?
        if case .onlyHere(let l)? = model.removal?.question { left = l }
        check(left?.items.count == 1 && left?.items.first?.text.contains("unfinished.bin") == true
              && left?.bytes == UInt64(size) && model.vaults.contains { $0.id == v.id },
              "Delete Vault asks about a change that is only on this Mac, and deletes nothing yet")
        let to = FileManager.default.temporaryDirectory.appendingPathComponent("lt-unsent-\(getpid())")
        defer { try? FileManager.default.removeItem(at: to) }
        guard var answer = model.removal else { return }
        model.removal = nil
        answer.onlyHere = .save(to, restToo: true)
        await model.remove(answer)
        let copy = try? Data(contentsOf: to.appendingPathComponent("unfinished.bin"))
        check(copy?.count == size && !model.vaults.contains { $0.id == v.id } && model.removal == nil,
              "it saves a copy first, and then deletes the vault")
    }

    /// `LOCKTIGHT_SELFTEST=upload`: a Finder change waits in the vault and an upload time has
    /// passed. The app must upload it by itself (scripts/live-outage-test.py checks the result).
    static func uploadSteps(passphrase: String) async -> Bool {
        let name = "locktight-selftest-\(getpid())"
        let defaults = UserDefaults(suiteName: name)!
        defaults.set(1000.0, forKey: "autoUploadConfiguredAt")
        let model = AppModel(settings: AppSettings(defaults: defaults))
        defer { defaults.removePersistentDomain(forName: name) }
        model.pauseAutoUploads(.untilResumed)
        await model.start()
        await model.unlock(passphrase: passphrase)
        guard await wait("unlocking", { model.phase == .unlocked && model.status != nil }) else { return false }
        let version = model.status?.vaultVersion ?? 0
        check((model.status?.stagedItems ?? 0) > 0 && !model.jobRunning, "a Finder change waits while automatic uploads are paused")
        model.resumeAutoUploads()
        _ = await wait("the automatic upload", timeout: 150) {
            model.settings.lastAutoUpload != nil && !model.jobRunning && model.status?.stagedItems == 0
        }
        check(model.settings.lastAutoUpload != nil, "the app starts the upload by itself (\(model.autoUploadLine))")
        check((model.status?.vaultVersion ?? 0) > version, "the vault moves from version \(version) to \(model.status?.vaultVersion ?? 0)")
        await model.lock()
        _ = await wait("locking") { model.phase == .locked }
        check(model.phase == .locked, "and locks afterwards")
        return failures == 0
    }
}
