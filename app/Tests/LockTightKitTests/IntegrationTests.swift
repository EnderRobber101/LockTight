import Foundation
import XCTest
@testable import LockTightKit

/// End to end with the real `locktight` binary: a throwaway vault on a local stand-in for
/// Google Drive, unlocked as the app does it (quick unlock through the stdin pipe), driven
/// over the control socket, then locked by closing stdin.
///
/// The mount is real but hidden (`nobrowse`) and inside a temporary folder. The test never
/// reads through it (macOS may not allow this process to), and always unmounts.
final class IntegrationTests: XCTestCase {
    var root: URL!
    var cli: CLI!
    var daemons: [MountDaemon] = []

    static var workspace: URL {
        // app/Tests/LockTightKitTests/IntegrationTests.swift → workspace root
        URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
    }

    override func setUpWithError() throws {
        let env = ProcessInfo.processInfo.environment
        let bin = env["LOCKTIGHT_CLI"].map { URL(fileURLWithPath: $0) }
            ?? IntegrationTests.workspace.appendingPathComponent("target/release/locktight")
        guard FileManager.default.isExecutableFile(atPath: bin.path) else {
            throw XCTSkip("build the CLI first: cargo build --release (looked for \(bin.path))")
        }
        root = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("lt-app-\(UUID().uuidString.prefix(8))")
        try FileManager.default.createDirectory(at: root.appendingPathComponent("drive"), withIntermediateDirectories: true)
        cli = CLI(binary: bin, home: root.appendingPathComponent("home"))
    }

    override func tearDownWithError() throws {
        for d in daemons {
            d.closeStdin()
        }
        let deadline = Date().addingTimeInterval(15)
        while daemons.contains(where: { $0.isRunning }), Date() < deadline {
            Thread.sleep(forTimeInterval: 0.2)
        }
        for d in daemons where d.isRunning {
            d.endNow()
        }
        if let root, Self.mounted(root.appendingPathComponent("mnt")) {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: "/usr/sbin/diskutil")
            p.arguments = ["unmount", "force", root.appendingPathComponent("mnt").path]
            try? p.run()
            p.waitUntilExit()
        }
        XCTAssertFalse(root.map { Self.mounted($0.appendingPathComponent("mnt")) } ?? false,
                       "the test mount must be gone")
        if let root { try? FileManager.default.removeItem(at: root) }
    }

    static func mounted(_ path: URL) -> Bool {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/sbin/mount")
        let out = Pipe()
        p.standardOutput = out
        try? p.run()
        let text = String(decoding: out.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        p.waitUntilExit()
        let real = path.resolvingSymlinksInPath().path
        return text.contains(" on \(real) ") || text.contains(" on \(path.path) ")
    }

    /// Start a daemon and collect its events.
    func startDaemon(secrets: [String: String], vault: String) throws -> (MountDaemon, EventLog) {
        let log = EventLog()
        let d = MountDaemon(cli: cli, vault: vault, mountpoint: root.appendingPathComponent("mnt"),
                            options: MountOptions(ssdCache: "64MiB", ramCache: "64MiB", nobrowse: true)) { ev in
            log.append(ev)
        }
        daemons.append(d)
        try d.start(secrets: secrets)
        return (d, log)
    }

    /// Wait until no job runs and return the last job's result.
    func waitForJob(_ ctl: ControlClient, kind: String, timeout: TimeInterval = 120) async throws -> JobResult {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            let st = try await ctl.send(.status, as: MountStatus.self)
            if st.job == nil, let last = st.lastJob, last.kind == kind {
                return last
            }
            try await Task.sleep(nanoseconds: 200_000_000)
        }
        XCTFail("the \(kind) did not finish in \(Int(timeout)) s")
        throw LTError.invalid("timeout")
    }

    /// Storage lost the newest file list. A normal unlock says so with its own exit status, and
    /// the app puts the list back from this Mac before anything is unlocked.
    func testRestoreFileList() async throws {
        let pass = ["PASSPHRASE": "Correct-Horse-Battery!"]
        let drive = root.appendingPathComponent("drive")
        let v = try await cli.json(InitReply.self, ["init", "--backend", "local:\(drive.path)", "--blob-size", "1MiB",
                                                    "--kdf-memory-mib", "8",
                                                    "--save-kit", root.appendingPathComponent("kit.txt").path],
                                   secrets: ["NEW_PASSPHRASE": "Correct-Horse-Battery!"]).vaultId
        try await cli.check(["put", #filePath, "-y"], vault: v, secrets: pass)
        let listed = try await cli.run(["inspect"], vault: v, secrets: pass)
        var newest = (version: 0, name: "")
        for line in String(decoding: listed.stdout, as: UTF8.self).split(separator: "\n") {
            guard let at = line.range(of: "catalog snapshot v"), let n = Int(line[at.upperBound...]), n > newest.version
            else { continue }
            newest = (n, String(line.split(separator: " ")[0]))
        }
        XCTAssertGreaterThan(newest.version, 0)
        // There are two of it. On a disk the second one is called NAME~2.
        let folder = drive.appendingPathComponent("LockTight")
        let both = try FileManager.default.contentsOfDirectory(atPath: folder.path)
            .filter { $0 == newest.name || $0.hasPrefix(newest.name + "~") }
        XCTAssertEqual(both.count, 2)
        for f in both { try FileManager.default.removeItem(at: folder.appendingPathComponent(f)) }

        let refused = try await cli.run(["ls", "/"], vault: v, secrets: pass)
        XCTAssertEqual(refused.status, CLIResult.fileListLostStatus)
        let plan = try await cli.json(CatalogRecoveryPlanReply.self, ["repair", "--catalog-from-mac"], vault: v, secrets: pass)
        XCTAssertTrue(plan.allowed && plan.signedCopy && plan.affectedFiles.isEmpty && plan.missingBlobs == 0)
        XCTAssertFalse(plan.remoteVersions.contains(plan.localVersion))
        try await cli.check(["--json", "repair", "--catalog-from-mac", "--yes", "--token", String(plan.token)],
                            vault: v, secrets: pass)
        let opened = try await cli.run(["ls", "/"], vault: v, secrets: pass)
        XCTAssertEqual(opened.status, 0)
        XCTAssertTrue(String(decoding: opened.stdout, as: UTF8.self).contains("IntegrationTests.swift"))
    }

    /// The Mac goes to sleep. Whatever the vault's process is doing, "locked" means that it has
    /// ended, within the time that macOS waits.
    func testLockAtOnce() async throws {
        let pass = ["PASSPHRASE": "Correct-Horse-Battery!"]
        let v = try await cli.json(InitReply.self, ["init", "--backend", "local:\(root.appendingPathComponent("drive").path)",
                                                    "--blob-size", "1MiB", "--kdf-memory-mib", "8",
                                                    "--save-kit", root.appendingPathComponent("kit.txt").path],
                                   secrets: ["NEW_PASSPHRASE": "Correct-Horse-Battery!"]).vaultId
        try await cli.check(["put", cli.binary.path, "-y"], vault: v, secrets: pass)
        let mnt = root.appendingPathComponent("mnt")

        // In the middle of a job: an ordinary lock is refused, and this one is not.
        do {
            let (d, events) = try startDaemon(secrets: pass, vault: v)
            guard case .mounted(_, let socket, let pid) = try await events.next() else { return XCTFail("not mounted") }
            let ctl = ControlClient(socketPath: socket)
            try await ctl.send(.checkStart(maxRate: 100_000))
            let running = try await ctl.send(.status, as: MountStatus.self).job?.kind
            XCTAssertEqual(running, "check")
            do {
                try await ctl.send(.unmount())
                XCTFail("an ordinary lock went through during a check")
            } catch {}
            let start = Date()
            XCTAssertTrue(d.lockAtOnce(socketPath: socket, within: 15))
            XCTAssertLessThan(-start.timeIntervalSinceNow, 15)
            XCTAssertNil(VaultProcess(pid: pid))
            // The volume is a separate question. A busy Mac needs a moment to let go of it.
            for _ in 0..<50 where VaultVolume.isListed(at: mnt.path) != false {
                try await Task.sleep(nanoseconds: 100_000_000)
            }
            XCTAssertEqual(VaultVolume.isListed(at: mnt.path), false)
            XCTAssertFalse(Self.mounted(mnt))
        }

        // Its process hangs: it is ended, and the next unlock works.
        do {
            let (d, events) = try startDaemon(secrets: pass, vault: v)
            guard case .mounted(_, let socket, let pid) = try await events.next() else { return XCTFail("not mounted") }
            kill(pid, SIGSTOP)
            XCTAssertTrue(d.lockAtOnce(socketPath: socket, within: 4))
            XCTAssertNil(VaultProcess(pid: pid))
            guard case .exited(let status, _) = try await events.next() else { return XCTFail("no exit reported") }
            XCTAssertEqual(status, MountDaemon.endedToLockStatus)
            // Nothing could unmount it: the app says so, and the next unlock removes it.
            XCTAssertEqual(VaultVolume.isListed(at: mnt.path), true)
            let (next, log) = try startDaemon(secrets: pass, vault: v)
            let first = try await log.next()
            guard case .mounted = first else { return XCTFail("the volume that was left was not replaced: \(first)") }
            XCTAssertEqual(VaultVolume.isListed(at: mnt.path), true)
            next.closeStdin()
            guard case .unmounted = try await log.next(), case .exited(0, _) = try await log.next()
            else { return XCTFail("did not lock") }
            XCTAssertEqual(VaultVolume.isListed(at: mnt.path), false)
        }

        // While it is still being unlocked there is no socket to ask.
        do {
            let (d, _) = try startDaemon(secrets: pass, vault: v)
            XCTAssertTrue(d.lockAtOnce(socketPath: nil, within: 15))
            XCTAssertNil(VaultProcess(pid: d.pid))
            XCTAssertFalse(Self.mounted(mnt))
        }

        // One that LockTight did not start is asked, and not ended. If it hangs, the answer is no.
        do {
            let (d, events) = try startDaemon(secrets: pass, vault: v)
            guard case .mounted(_, let socket, let pid) = try await events.next(),
                  let process = VaultProcess(pid: pid) else { return XCTFail("not mounted") }
            kill(pid, SIGSTOP)
            XCTAssertFalse(VaultLock.atOnce(socketPath: socket, process: process, within: 1))
            XCTAssertEqual(process.state, .running)
            kill(pid, SIGCONT)
            // The app asks again when the Mac wakes.
            XCTAssertTrue(VaultLock.atOnce(socketPath: socket, process: process, within: 14))
            XCTAssertFalse(d.isRunning)
        }
    }

    /// The release review of 2026-12-24 on a real mount: an app flushes half a file and pauses for
    /// longer than any waiting time, and a folder that was deleted got something new since.
    func testAPausedSaveAndADeletedFolder() async throws {
        let pass = ["PASSPHRASE": "Local-Review-Temp7!"]
        let storage = root.appendingPathComponent("drive")
        let vault = try await cli.json(InitReply.self, ["init", "--backend", "local:\(storage.path)",
            "--blob-size", "1MiB", "--kdf-memory-mib", "8", "--save-kit", root.appendingPathComponent("kit.txt").path],
            secrets: ["NEW_PASSPHRASE": "Local-Review-Temp7!"]).vaultId
        let fm = FileManager.default
        let inbox = root.appendingPathComponent("inbox")
        try fm.createDirectory(at: inbox.appendingPathComponent("sub"), withIntermediateDirectories: true)
        for f in ["inbox/a.txt", "inbox/sub/b.txt", "memo.txt", "later.txt"] {
            try Data("complete \(f)".utf8).write(to: root.appendingPathComponent(f))
        }
        let memo = root.appendingPathComponent("memo.txt"), later = root.appendingPathComponent("later.txt")
        try await cli.check(["put", inbox.path, memo.path, "-y"], vault: vault, secrets: pass)
        let mnt = root.appendingPathComponent("mnt")
        let (first, events) = try startDaemon(secrets: pass, vault: vault)
        guard case .mounted = try await events.next() else { return XCTFail("first mount") }
        do {
            _ = try fm.contentsOfDirectory(atPath: mnt.path)
        } catch CocoaError.fileReadNoPermission {
            throw XCTSkip("macOS does not let this program use files on network volumes: run it in Terminal")
        }
        try fm.removeItem(at: mnt.appendingPathComponent("inbox"))
        first.closeStdin()
        guard case .unmounted = try await events.next(), case .exited(0, _) = try await events.next()
        else { return XCTFail("first lock") }
        try await cli.check(["put", later.path, "--to", "/inbox/sub", "-y"], vault: vault, secrets: pass)

        func stored(_ path: String) async throws -> String? {
            let out = root.appendingPathComponent("out-\(UUID().uuidString)")
            let r = try await cli.run(["get", path, out.path], vault: vault, secrets: pass)
            return r.status == 0 ? try String(contentsOf: out, encoding: .utf8) : nil
        }
        let (second, log) = try startDaemon(secrets: pass, vault: vault)
        guard case .mounted(_, let socket, _) = try await log.next() else { return XCTFail("second mount") }
        let ctl = ControlClient(socketPath: socket)
        func upload() async throws -> PlanReply {
            let plan = try await ctl.send(.scheduledChanges, as: PlanReply.self, timeout: 60)
            if !plan.empty {
                try await ctl.send(.scheduledCommit(maxReplacedOrDeleted: 50))
                let job = try await waitForJob(ctl, kind: "commit")
                XCTAssertTrue(job.ok, job.message)
            }
            return plan
        }
        // The new file is there in Finder, and the person is told.
        XCTAssertEqual(try String(contentsOf: mnt.appendingPathComponent("inbox/sub/later.txt"), encoding: .utf8), "complete later.txt")
        let notes = try await ctl.send(.status, as: MountStatus.self).notes ?? []
        XCTAssertTrue(notes.contains { $0.contains("/inbox was not deleted") }, "\(notes)")

        let output = try FileHandle(forWritingTo: mnt.appendingPathComponent("memo.txt"))
        try output.truncate(atOffset: 0)
        try output.write(contentsOf: Data("part one".utf8))
        try output.synchronize()
        try await Task.sleep(nanoseconds: 32_000_000_000)
        let paused = try await upload()
        XCTAssertEqual(paused.waiting?.map(\.path), ["/memo.txt"])
        XCTAssertTrue(paused.waiting?.first?.isBeingSaved == true, paused.waiting?.first?.reason ?? "")
        XCTAssertEqual(paused.changes.overwritten.count, 0)
        XCTAssertEqual(Set(paused.changes.deleted.map(\.path)), ["/inbox/a.txt", "/inbox/sub/b.txt"])

        try output.write(contentsOf: Data(" and two".utf8))
        try output.close()
        try await Task.sleep(nanoseconds: 32_000_000_000)
        let done = try await upload()
        XCTAssertEqual(done.waiting?.count, 0)
        XCTAssertEqual(done.changes.overwritten.map(\.path), ["/memo.txt"])
        second.closeStdin()
        guard case .unmounted = try await log.next(), case .exited(0, _) = try await log.next()
        else { return XCTFail("second lock") }
        let last = [try await stored("/memo.txt"), try await stored("/inbox/sub/later.txt"), try await stored("/inbox/a.txt")]
        XCTAssertEqual(last, ["part one and two", "complete later.txt", nil])
    }

    func testAppFlowEndToEnd() async throws {
        // 1. Create a vault the way the setup screen does.
        let initArgs = ["init", "--name=-Family photos", "--backend", "local:\(root.appendingPathComponent("drive").path)",
                        "--blob-size", "4MiB", "--kdf-memory-mib", "8", "--parity", "4+1"]
        let created = try await cli.json(InitReply.self, initArgs, secrets: ["NEW_PASSPHRASE": "Correct-Horse-Battery!"])
        XCTAssertEqual(created.wordList.count, 24)

        let vaults = try await cli.json(VaultsReply.self, ["vaults"]).vaults
        XCTAssertEqual(vaults.map(\.id), [created.vaultId])
        XCTAssertEqual(vaults.first?.quickUnlock, false)
        XCTAssertNil(vaults.first?.mounted)
        XCTAssertEqual(vaults.first?.title, "-Family photos")

        // The vault takes no files until the recovery kit is confirmed.
        XCTAssertEqual(vaults.first?.kit, .unfinished)
        let early = try await cli.run(["put", #filePath, "-y"], vault: created.vaultId,
                                      secrets: ["PASSPHRASE": "Correct-Horse-Battery!"])
        XCTAssertEqual(early.status, 5)
        try await cli.check(["kit", "confirm"], vault: created.vaultId,
                            secrets: ["PASSPHRASE": "Correct-Horse-Battery!", "RECOVERY_WORDS": created.words])
        let ready = try await cli.json(VaultsReply.self, ["vaults"]).vaults
        XCTAssertEqual(ready.first?.kit, .confirmed)

        // 2. A wrong passphrase fails before mounting, with the CLI's message.
        do {
            let (_, events) = try startDaemon(secrets: ["PASSPHRASE": "wrong"], vault: created.vaultId)
            let ev = try await events.next()
            guard case .exited(let status, let message) = ev else {
                return XCTFail("expected the daemon to exit, got \(ev)")
            }
            XCTAssertNotEqual(status, 0)
            XCTAssertTrue(message?.localizedCaseInsensitiveContains("passphrase") ?? false, message ?? "")
        }

        // 3. Turn on quick unlock and seal its key (software key here; the Secure Enclave in the app).
        let q = try await cli.json(QuickKeyReply.self, ["quick-unlock", "enable"], vault: created.vaultId,
                                   secrets: ["PASSPHRASE": "Correct-Horse-Battery!"])
        XCTAssertEqual(q.quickKey.count, 64)
        let store = QuickUnlockStore(folder: root.appendingPathComponent("app"), keys: SoftwareKeys())
        try store.save(vaultId: created.vaultId, quickKey: q.quickKey)
        let quick = try store.load(vaultId: created.vaultId, reason: "test")
        let listed = try await cli.json(VaultsReply.self, ["vaults"]).vaults
        XCTAssertEqual(listed.first?.quickUnlock, true)

        // 4. Unlock with it.
        let (daemon, events) = try startDaemon(secrets: ["QUICK_KEY": quick], vault: created.vaultId)
        let mounted = try await events.next()
        guard case .mounted(_, let socket, let pid) = mounted else {
            return XCTFail("expected mounted, got \(mounted)")
        }
        XCTAssertEqual(pid, daemon.pid)
        let ctl = ControlClient(socketPath: socket)

        var st = try await ctl.send(.status, as: MountStatus.self)
        XCTAssertEqual(st.stagedItems, 0)
        XCTAssertNil(st.job)
        let v0 = st.vaultVersion

        // The CLI sees the running mount too.
        let whileMounted = try await cli.json(VaultsReply.self, ["vaults"]).vaults
        XCTAssertEqual(whileMounted.first?.mounted?.socket, socket)

        // 5. Upload two files straight from this Mac (the drag-and-drop path).
        let src = root.appendingPathComponent("src")
        try FileManager.default.createDirectory(at: src, withIntermediateDirectories: true)
        try Data(repeating: 7, count: 300_000).write(to: src.appendingPathComponent("a.bin"))
        try Data("hello".utf8).write(to: src.appendingPathComponent("b.txt"))
        let plan = try await ctl.send(.uploadPlan(paths: [src.appendingPathComponent("a.bin").path,
                                                         src.appendingPathComponent("b.txt").path],
                                                 dest: "/inbox"), as: PlanReply.self, timeout: 120)
        XCTAssertFalse(plan.empty)
        XCTAssertEqual(Set(plan.changes.added.map(\.path)), ["/inbox/a.bin", "/inbox/b.txt"])
        XCTAssertEqual(plan.changes.bytesAdded, 300_005)

        // A token that doesn't match the preview is refused.
        do {
            try await ctl.send(.upload(token: plan.token &+ 1))
            XCTFail("a stale token must be refused")
        } catch LTError.control(let m) {
            XCTAssertTrue(m.contains("not the newest preview"), m)
        }
        try await ctl.send(.upload(token: plan.token))
        let up = try await waitForJob(ctl, kind: "upload")
        XCTAssertTrue(up.ok, up.message)
        let upData = try XCTUnwrap(up.data.decode(UploadJobData.self))
        XCTAssertEqual(upData.files, 2)
        st = try await ctl.send(.status, as: MountStatus.self)
        XCTAssertGreaterThan(st.vaultVersion, v0)

        // 6. Nothing is staged in Finder.
        let changes = try await ctl.send(.changes, as: PlanReply.self)
        XCTAssertTrue(changes.empty)

        // 7. Offline pinning.
        try await ctl.send(.pin("/inbox/b.txt"), timeout: 60)
        var pins = try await ctl.send(.pins, as: PinsReply.self).pins
        XCTAssertEqual(pins, ["/inbox/b.txt"])
        try await ctl.send(.unpin("/inbox/b.txt"))
        pins = try await ctl.send(.pins, as: PinsReply.self).pins
        XCTAssertEqual(pins, [])

        // 8. Mode and cache settings apply live.
        try await ctl.send(.mode(.slow))
        st = try await ctl.send(.status, as: MountStatus.self)
        XCTAssertTrue(st.isSlow)
        try await ctl.send(.mode(.fast))
        st = try await ctl.send(.status, as: MountStatus.self)
        XCTAssertEqual(st.internetMode, .fast)
        XCTAssertEqual(st.downloadsAtOnce, 16)
        XCTAssertEqual(st.uploadsAtOnce, 8)
        try await ctl.send(.mode(.normal))
        st = try await ctl.send(.status, as: MountStatus.self)
        XCTAssertEqual(st.internetMode, .normal)
        XCTAssertEqual(st.downloadsAtOnce, InternetMode.normal.downloads)
        try await ctl.send(.cache(ssdCap: 128 << 20, ramCap: 32 << 20))
        st = try await ctl.send(.status, as: MountStatus.self)
        XCTAssertEqual(st.ssd.cap, 128 << 20)
        XCTAssertEqual(st.ram.cap, 32 << 20)

        // The vault can be renamed while it is open, and lose its name.
        try await ctl.send(.name("Tax papers"), timeout: 60)
        var named = try await cli.json(VaultsReply.self, ["vaults"]).vaults
        XCTAssertEqual(named.first?.name, "Tax papers")
        do {
            try await ctl.send(.name("two\nlines"), timeout: 60)
            XCTFail("a name of two lines must be refused")
        } catch LTError.control(let m) {
            XCTAssertTrue(m.contains("one line"), m)
        }
        try await ctl.send(.name(""), timeout: 60)
        named = try await cli.json(VaultsReply.self, ["vaults"]).vaults
        XCTAssertNil(named.first?.name)
        XCTAssertEqual(named.first?.title, "Vault \(created.vaultId.prefix(8))")
        st = try await ctl.send(.status, as: MountStatus.self)
        XCTAssertNil(st.signedOutSince)

        // 9. Full Check: notice first, then run it.
        let notice = try await ctl.send(.checkPlan(), as: CheckPlanReply.self, timeout: 60)
        XCTAssertGreaterThan(notice.objectsTotal, 0)
        XCTAssertFalse(notice.notice.isEmpty)
        try await ctl.send(.checkStart())
        let check = try await waitForJob(ctl, kind: "check")
        XCTAssertTrue(check.ok, check.message)
        let report = try XCTUnwrap(check.data.decode(CheckJobData.self))
        XCTAssertTrue(report.finished)
        XCTAssertTrue(report.clean)
        XCTAssertTrue(report.report.isClean)

        // 10. Nothing to repair.
        let repair = try await ctl.send(.repairPlan, as: RepairPlanReply.self, timeout: 60)
        XCTAssertTrue(repair.empty)
        XCTAssertEqual(repair.unrepairable, [])

        // 11. Lock: close stdin; the daemon unmounts and exits cleanly.
        daemon.closeStdin()
        var sawUnmounted = false
        var exitStatus: Int32?
        while exitStatus == nil {
            switch try await events.next() {
            case .unmounted(let reason, let staged):
                sawUnmounted = true
                XCTAssertEqual(reason, "app closed")
                XCTAssertEqual(staged, 0)
            case .exited(let s, _):
                exitStatus = s
            default:
                break
            }
        }
        XCTAssertTrue(sawUnmounted)
        XCTAssertEqual(exitStatus, 0)
        XCTAssertFalse(Self.mounted(root.appendingPathComponent("mnt")))
        let after = try await cli.json(VaultsReply.self, ["vaults"]).vaults
        XCTAssertNil(after.first?.mounted)

        // 12. The vault verifies, and turning quick unlock off makes the sealed key useless.
        try await cli.check(["verify"], vault: created.vaultId, secrets: ["PASSPHRASE": "Correct-Horse-Battery!"])
        _ = try await cli.json(JSONValue.self, ["quick-unlock", "disable"], vault: created.vaultId)
        let (_, ev2) = try startDaemon(secrets: ["QUICK_KEY": quick], vault: created.vaultId)
        let refused = try await ev2.next()
        guard case .exited(let s2, _) = refused else {
            return XCTFail("a disabled quick-unlock key must not unlock, got \(refused)")
        }
        XCTAssertNotEqual(s2, 0)
    }
}

/// Events from a daemon, in order.
final class EventLog: @unchecked Sendable {
    private let lock = NSLock()
    private var events: [MountEvent] = []
    private var taken = 0

    func append(_ e: MountEvent) { lock.withLock { events.append(e) } }

    /// The next event not returned yet, waiting up to `timeout`.
    func next(timeout: TimeInterval = 60) async throws -> MountEvent {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            let e: MountEvent? = lock.withLock {
                guard taken < events.count else { return nil }
                taken += 1
                return events[taken - 1]
            }
            if let e { return e }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTFail("no mount event within \(Int(timeout)) s")
        throw LTError.invalid("timeout")
    }
}

/// The Backups window's commands, end to end with the real CLI against a local folder.
final class BackupIntegrationTests: XCTestCase {
    var root: URL!
    var client: BackupClient!

    override func setUpWithError() throws {
        let env = ProcessInfo.processInfo.environment
        let bin = env["LOCKTIGHT_CLI"].map { URL(fileURLWithPath: $0) }
            ?? IntegrationTests.workspace.appendingPathComponent("target/release/locktight")
        guard FileManager.default.isExecutableFile(atPath: bin.path) else {
            throw XCTSkip("build the CLI first: cargo build --release")
        }
        root = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("lt-backup-\(UUID().uuidString.prefix(8))")
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        client = BackupClient(cli: CLI(binary: bin, home: root.appendingPathComponent("home")))
    }

    override func tearDownWithError() throws {
        if let root { try? FileManager.default.removeItem(at: root) }
    }

    func write(_ rel: String, _ text: String) throws {
        let u = root.appendingPathComponent("Documents/\(rel)")
        try FileManager.default.createDirectory(at: u.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data(text.utf8).write(to: u)
    }

    func testBackupFlow() async throws {
        let fm = FileManager.default
        try write("notes/todo.txt", "buy milk\n")
        try write("big.txt", String(repeating: "lorem ipsum dolor sit amet\n", count: 120_000))
        let none = try await client.sets()
        XCTAssertEqual(none, [])

        // Set up: the key file lands in the chosen folder (a USB drive in real life).
        let usb = root.appendingPathComponent("usb")
        try fm.createDirectory(at: usb, withIntermediateDirectories: true)
        let target = "local:\(root.appendingPathComponent("disk").path)"
        let made = try await client.initBackup(set: "main", folders: [root.appendingPathComponent("Documents")],
                                               target: target, keyFolder: usb, testing: BackupTestGeometry())
        let keyFile = URL(fileURLWithPath: try XCTUnwrap(made.keyFile))
        XCTAssertTrue(fm.fileExists(atPath: keyFile.path))
        let one = try await client.sets()
        XCTAssertEqual(one, ["main"])
        var st = try await client.status(set: nil)
        XCTAssertTrue(st.needsKeyCheck)
        XCTAssertEqual(st.backupId, made.backupId)

        // No backup before the key file is checked.
        let early = try await client.runTask(set: nil).run { _ in }
        XCTAssertNotEqual(early.status, 0)
        XCTAssertTrue(early.errorMessage.contains("verify-key"), early.errorMessage)

        let v = try await client.verifyKey(set: nil, file: keyFile, trashDownloadsCopy: false)
        XCTAssertEqual(v.backupId, made.backupId)

        // The Stop button: it exits normally and says so, makes no version, and the status
        // knows the person ended it.
        let halted = try client.runTask(set: nil)
        async let ended = halted.run { _ in }
        while !halted.send(.stop) { try await Task.sleep(nanoseconds: 2_000_000) }
        let end = try await ended
        XCTAssertTrue(end.wasStopped, end.errorMessage)
        st = try await client.status(set: nil)
        XCTAssertEqual(st.lastRun?.stopped, true)
        XCTAssertTrue(st.versions.isEmpty)
        XCTAssertFalse(halted.send(.resume), "it has ended")

        // Paused and continued with the buttons.
        final class Seen: @unchecked Sendable { var states: [TransferState] = []; let lock = NSLock() }
        let seen = Seen()
        try write("more.bin", String(repeating: "0123456789abcdef", count: 400_000))
        let held = try client.runTask(set: nil)
        async let heldEnd = held.run { line in
            if let p = BackupProgress.parse(line) { seen.lock.withLock { seen.states.append(p.transferState) } }
        }
        while !held.send(.pause) { try await Task.sleep(nanoseconds: 2_000_000) }
        try await Task.sleep(nanoseconds: 1_600_000_000)
        XCTAssertTrue(held.send(.resume), "a paused backup is still there")
        let first = try await heldEnd.lastJSON(BackupRunReport.self)
        XCTAssertEqual(first.filesTotal, 3)
        XCTAssertTrue(seen.lock.withLock { seen.states.contains(.paused) }, "\(seen.states)")
        try fm.removeItem(at: root.appendingPathComponent("Documents/more.bin"))

        // Back up, with progress lines on the way.
        final class Lines: @unchecked Sendable { var n = 0; let lock = NSLock() }
        let lines = Lines()
        let result = try await client.runTask(set: nil).run { line in
            if BackupProgress.parse(line) != nil { lines.lock.lock(); lines.n += 1; lines.lock.unlock() }
        }
        let report = try result.lastJSON(BackupRunReport.self)
        XCTAssertEqual(report.version, first.version + 1)
        XCTAssertEqual(report.filesTotal, 2)
        XCTAssertTrue(report.damagedBlobs.isEmpty)

        st = try await client.config(set: nil, addExcludes: ["*.bak"], schedule: "daily")
        XCTAssertEqual(st.schedule, "daily")
        XCTAssertTrue(st.excludes.contains("*.bak"))
        XCTAssertFalse(st.needsKeyCheck)
        try write("notes/todo.txt", "buy milk and eggs\n")
        _ = try await client.runTask(set: nil).run { _ in }.lastJSON(BackupRunReport.self)
        try await client.pin(set: nil, version: report.version)
        st = try await client.status(set: nil)
        XCTAssertEqual(st.versions.map(\.version), [report.version + 1, report.version])
        XCTAssertEqual(st.versions.first { $0.pinned }?.version, report.version)

        // Restore on "another Mac": only the key file and the target.
        let vs = try await client.versions(key: .file(keyFile), target: target)
        XCTAssertEqual(vs.versions.map(\.version), [report.version + 1, report.version])
        XCTAssertTrue(vs.versions.allSatisfy { $0.problem == nil })
        let dest = root.appendingPathComponent("restored")
        let rr = try await client.restoreTask(key: .file(keyFile), target: target, version: "previous",
                                              to: dest, overwrite: false).run { _ in }
        let restored = try rr.lastJSON(BackupRestoreReply.self)
        XCTAssertEqual(restored.version, report.version)
        XCTAssertEqual(restored.filesRestored, 2)
        XCTAssertEqual(try String(contentsOf: dest.appendingPathComponent("Documents/notes/todo.txt"), encoding: .utf8), "buy milk\n")

        // Typing the words works too; a wrong key finds nothing.
        let text = try String(contentsOf: keyFile, encoding: .utf8)
        let rx = try NSRegularExpression(pattern: #"\b\d{1,2}\.\s+([a-z]+)"#)
        let words = rx.matches(in: text, range: NSRange(text.startIndex..., in: text)).map {
            String(text[Range($0.range(at: 1), in: text)!])
        }
        XCTAssertEqual(words.count, 24)
        let typed = try await client.versions(key: .typed(words.joined(separator: " ")), target: target)
        XCTAssertEqual(typed.backupId, made.backupId)
        do {
            _ = try await client.versions(key: .typed(String(repeating: "abandon ", count: 23) + "art"), target: target)
            XCTFail("a key that made no backup must not list versions")
        } catch {}

        try await client.forget(set: nil)
        let after = try await client.sets()
        XCTAssertEqual(after, [])
        XCTAssertTrue(fm.fileExists(atPath: root.appendingPathComponent("disk/LockTight").path), "forget leaves the target alone")
    }
}
