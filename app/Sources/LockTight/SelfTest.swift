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
        NSApp.setActivationPolicy(.prohibited)
        Task { @MainActor in
            let ok = switch ProcessInfo.processInfo.environment["LOCKTIGHT_SELFTEST"] {
            case "upload": await uploadSteps(passphrase: passphrase)
            case "signin": await signInSteps(passphrase: passphrase)
            default: await steps(passphrase: passphrase)
            }
            exit(ok ? 0 : 1)
        }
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

        await secondVault(model, passphrase: passphrase)
        await cutOffSetup(defaults: defaults, passphrase: passphrase)
        print(failures == 0 ? "PASS: app self-test" : "FAIL: \(failures) step(s) failed")
        return failures == 0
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
        check(model.vault?.id == lost.vaultId && model.vault?.kitPending == true,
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
            try await model.confirmKit(lost, passphrase: passphrase)
            check(false, "the earlier words are refused")
        } catch {
            check(true, "the earlier words are refused")
        }
        do {
            try await model.confirmKit(resumed.kit, passphrase: resumed.passphrase)
        } catch {
            check(false, "the new words are confirmed: \(error)")
            return
        }
        await model.finishSetup(vaultId: lost.vaultId, passphrase: passphrase)
        guard await wait("the finished vault to unlock", { model.phase == .unlocked }) else { return }
        check(model.vault?.kitPending != true && model.resumedSetup == nil, "once confirmed, the vault opens")
        await model.lock()
        _ = await wait("the third vault to lock") { model.phase == .locked }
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
        do {
            try await model.recoverVault(backend: backend, words: RecoveryKit.cleanWords(text), passphrase: passphrase)
            check(false, "recovering a vault that is already here is refused")
        } catch {
            check("\(error)".contains("already set up"), "recovering a vault that is already here is refused")
        }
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
        print(failures == 0 ? "PASS: sign-in self-test" : "FAIL: \(failures) step(s) failed")
        return failures == 0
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
