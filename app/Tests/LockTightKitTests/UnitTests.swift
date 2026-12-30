import CryptoKit
import XCTest
@testable import LockTightKit

final class ModelTests: XCTestCase {
    func testTokensKeepAll64Bits() throws {
        // Plan tokens are the first 8 bytes of a SHA-512: they use the full u64 range, which a
        // Double would round. Commit/upload compare them exactly.
        let json = #"{"ok":true,"data":{"token":18446744073709551557,"empty":false,"summary":"s","diff":"d","changes":{"operation":"put","added":[{"path":"/a","size":3,"sha512":null}]}}}"#
        let env = try LT.decoder.decode(Envelope<PlanReply>.self, from: Data(json.utf8))
        XCTAssertEqual(env.data?.token, 18_446_744_073_709_551_557)
        XCTAssertEqual(env.data?.changes.added.first?.path, "/a")
        XCTAssertEqual(env.data?.changes.renamed, [], "missing lists decode as empty")

        let req = String(decoding: try ControlRequest.upload(token: 18_446_744_073_709_551_557).json(),
                         as: UTF8.self)
        XCTAssertEqual(req, #"{"cmd":"upload","token":18446744073709551557}"#)
    }

    func testRequestsUseSnakeCaseAndOmitUnsetFields() throws {
        func s(_ r: ControlRequest) throws -> String { String(decoding: try r.json(), as: UTF8.self) }
        XCTAssertEqual(try s(.status), #"{"cmd":"status"}"#)
        XCTAssertEqual(try s(.checkStart(sample: 0.05, maxRate: 1_000_000)),
                       #"{"cmd":"check_start","max_rate":1000000,"restart":false,"sample":0.05}"#)
        XCTAssertEqual(try s(.cache(ssdCap: 1 << 30)), #"{"clear":false,"cmd":"cache","ssd_cap":1073741824}"#)
        XCTAssertEqual(try s(.commit(token: 7)), #"{"background":true,"cmd":"commit","token":7}"#)
        XCTAssertEqual(try s(.changes), #"{"cmd":"changes"}"#)
        XCTAssertEqual(try s(.scheduledChanges), #"{"cmd":"changes","scheduled":true}"#)
        XCTAssertEqual(try s(.scheduledCommit(maxReplacedOrDeleted: 50)),
                       #"{"background":true,"cmd":"commit","max_replaced_or_deleted":50,"scheduled":true}"#)
        XCTAssertEqual(try s(.scheduledCommit(maxReplacedOrDeleted: nil)),
                       #"{"background":true,"cmd":"commit","scheduled":true}"#)
        XCTAssertEqual(try s(.takeOver(token: 9, otherMacStopped: true)),
                       #"{"cmd":"take_over","other_mac_stopped":true,"token":9}"#)
        XCTAssertEqual(try s(.resume(token: 3)), #"{"cmd":"resume","token":3}"#)
        XCTAssertEqual(try s(.resumePlan), #"{"cmd":"resume_plan"}"#)
        XCTAssertEqual(try s(.catalogRecovery(token: 4)), #"{"cmd":"catalog_recovery","token":4}"#)
        XCTAssertEqual(try s(.discard()), #"{"cmd":"discard"}"#)
    }

    func testLeftForLaterAndUnsentDecode() throws {
        let job = #"{"kind":"commit","ok":true,"message":"","finished":5,"data":{"version":3,"being_saved":1,"waiting":[{"path":"/a","reason":"it is still being saved"},{"path":"/b","reason":"it would become empty"},{"path":"/c","reason":"Pages still has it open and may not be done with it"}]}}"#
        let j = try LT.decoder.decode(JobResult.self, from: Data(job.utf8))
        XCTAssertEqual(j.leftForLater.beingSaved, 1)
        XCTAssertEqual(j.leftForLater.waiting?.count, 3)
        XCTAssertEqual(j.leftForLater.needsPerson.map(\.path), ["/b"])
        // An upload that a person started says nothing about it.
        let old = #"{"kind":"commit","ok":true,"message":"","finished":5,"data":{"version":3}}"#
        XCTAssertEqual(try LT.decoder.decode(JobResult.self, from: Data(old.utf8)).leftForLater, LeftForLater())
        let held = LeftOut(path: "/a", reason: "the vault has a different version of it than the one this was made from")
        XCTAssertTrue(held.isWhole && held.replacesAnother)
        XCTAssertFalse(LeftOut(path: "/a", reason: "part of it is missing").isWhole)
    }

    /// What the app asks the command line tool for when a vault leaves this Mac, and what it makes
    /// of the answers.
    func testRemovalAsksAndAnswers() throws {
        let vault = VaultEntry(id: String(repeating: "a", count: 32), backend: "local:/Volumes/X", createdAt: 0,
                               isDefault: true, dir: "/tmp", quickUnlock: false, mounted: nil)
        XCTAssertEqual(vault.place, "the folder /Volumes/X")
        let to = URL(fileURLWithPath: "/tmp/new folder")
        var delete = Removal(.delete, vault, passphrase: "p")
        XCTAssertEqual(delete.arguments, ["destroy", "--yes"])
        delete.withoutList = true
        delete.onlyHere = .save(to, restToo: false)
        XCTAssertEqual(delete.arguments, ["destroy", "--yes", "--without-list", "--save-unsent-to", "/tmp/new folder"])
        delete.onlyHere = .save(to, restToo: true)
        XCTAssertEqual(delete.arguments.last, "--discard-unsent")
        delete.onlyHere = .discard
        XCTAssertEqual(delete.arguments, ["destroy", "--yes", "--without-list", "--discard-unsent"])
        var remove = Removal(.remove, vault)
        XCTAssertEqual(remove.arguments, ["forget", "--yes"])
        remove.withoutPassphrase = true
        remove.onlyHere = .save(to, restToo: false)
        XCTAssertEqual(remove.arguments, ["forget", "--yes", "--no-passphrase", "--save-to", "/tmp/new folder"])
        // Given after all, it is used.
        remove.passphrase = "p"
        remove.onlyHere = .discard
        XCTAssertEqual(remove.arguments, ["forget", "--yes", "--discard"])
        XCTAssertFalse(remove.signedOut)
        remove.signedOut = true
        XCTAssertEqual(remove.arguments, ["forget", "--yes", "--signed-out", "--discard"])
        delete.signedOut = true
        XCTAssertFalse(delete.arguments.contains("--signed-out"))

        func said(_ status: Int32, _ out: String = "") -> CLIResult {
            CLIResult(status: status, stdout: Data(out.utf8), stderr: "error: why\n")
        }
        let left = #"{"items":[{"path":"/a","what":"new","size":3,"text":"/a (new file, 3 B)"}],"bytes":3,"unfinished_upload":true,"saved":false,"files":[{"path":"/b","size":4}],"file_count":120,"file_bytes":900,"list_damaged":false,"failed":[],"failed_count":0}"#
        for r in [delete, remove] {
            guard case .question(.onlyHere(let u)) = r.answer(said(7, "a note\n" + left + "\n")) else { return XCTFail() }
            XCTAssertTrue(u.unfinishedUpload && u.items.count == 1 && u.files == [.init(path: "/b", size: 4)])
            XCTAssertTrue(u.fileCount == 120 && u.changesHaveFiles)
            // An answer that the app cannot read must not look as if there was nothing.
            guard case .failed = r.answer(said(7, "{}")) else { return XCTFail() }
            guard case .failed(.cli("why")) = r.answer(said(9)) else { return XCTFail() }
            guard case .failed(.signedOut) = r.answer(said(3)) else { return XCTFail() }
        }
        guard case .done(let did) = remove.answer(said(0, #"{"removed":true,"changes":1,"files":2,"renamed":3}"#)) else { return XCTFail() }
        XCTAssertEqual(did, RemovedReply(changes: 1, files: 2, renamed: 3))
        guard case .question(.passphrase) = remove.answer(said(8)) else { return XCTFail() }
        // The question about the list is asked once.
        guard case .failed = delete.answer(said(4)) else { return XCTFail() }
        delete.withoutList = false
        guard case .question(.noList) = delete.answer(said(4)) else { return XCTFail() }
        let again = delete.asking(.noList, problem: "why")
        XCTAssertTrue(again.id != delete.id && again.problem == "why" && again.passphrase == "p")
        XCTAssertNil(again.asking(.noList).problem)
    }

    func testStatusAndJobResultDecode() throws {
        let json = """
        {"mountpoint":"/Users/x/LockTight","mode":"slow","zip_folders":true,"vault_version":12,
         "staged_items":3,"staged_bytes":4096,"local_only_items":1,"committing":false,
         "job":{"kind":"check","started":1,"phase":"checking","bytes_read":0,"bytes_uploaded":0,
                "bytes_downloaded":50,"total_bytes":200,"files_done":0,"total_files":0,"pausing":false},
         "last_job":{"kind":"upload","ok":true,"message":"done","finished":5,
                     "data":{"files":2,"bytes_in":10,"bytes_stored":8,"blobs_written":1,"version":12}},
         "ram":{"bytes":1,"cap":2,"entries":3,"hits":4,"misses":5},
         "ssd":{"bytes":1,"cap":2,"pages":3,"pinned_pages":4,"pinned_bytes":5,"hits":6,"misses":7},
         "transfer":{"bytes_downloaded":1,"requests":2,"prefetched_pages":3}}
        """
        let st = try LT.decoder.decode(MountStatus.self, from: Data(json.utf8))
        XCTAssertTrue(st.isSlow)
        XCTAssertEqual(st.job?.fraction, 0.25)
        XCTAssertEqual(st.lastJob?.data.decode(UploadJobData.self)?.files, 2)
        XCTAssertEqual(st.ssd.pinnedBytes, 5)
        XCTAssertNil(st.ssd.diskFree)
        XCTAssertEqual(st.internetMode, .slow)
        // An older mount sends neither field: no banner, and the Mac counts as the writer.
        XCTAssertFalse(st.hasPending)
        XCTAssertFalse(st.readOnly)
        XCTAssertNil(st.disk)
    }

    func testAFullDiskSaysWhatHelps() throws {
        func room(_ level: String, _ refused: String) throws -> DiskRoom {
            try LT.decoder.decode(DiskRoom.self, from: Data(
                #"{"free":4294967296,"reserve":5368709120,"level":"\#(level)"\#(refused)}"#.utf8))
        }
        let ok = try room("ok", "")
        XCTAssertFalse(ok.needsAttention)
        let low = try room("low", "")
        XCTAssertTrue(low.needsAttention && !low.isFull)
        XCTAssertNil(low.refusedAt)
        XCTAssertTrue(low.advice(staged: 1 << 30, items: 3).contains("Upload your changes to free up to 1.00 GiB"))
        let full = try room("full", #","refused_at":5"#)
        XCTAssertTrue(full.isFull)
        XCTAssertEqual(full.refusedAt, 5)
        XCTAssertTrue(full.advice(staged: 0, items: 0).contains("Small files can still be saved"))
        XCTAssertTrue(full.advice(staged: 0, items: 0).contains("Empty the Trash"))
    }

    func testPausedAndStoppedUploadsDecode() throws {
        func job(_ extra: String) throws -> TransferState {
            let json = #"{"kind":"commit","started":1,"phase":"uploading","bytes_read":0,"bytes_uploaded":0,"bytes_downloaded":0,"total_bytes":0,"files_done":0,"total_files":0"# + extra + "}"
            return try LT.decoder.decode(JobView.self, from: Data(json.utf8)).transferState
        }
        // An older mount sends no pause fields: no buttons.
        XCTAssertEqual(try job(#","pausing":false"#), .fixed)
        XCTAssertEqual(try job(#","pausing":true"#), .pausing)
        XCTAssertEqual(try job(#","pausing":false,"can_pause":true,"paused":false,"stopping":false"#), .running)
        XCTAssertEqual(try job(#","pausing":true,"can_pause":true,"paused":false,"stopping":false"#), .pausing)
        XCTAssertEqual(try job(#","pausing":true,"can_pause":true,"paused":true,"stopping":false"#), .paused)
        XCTAssertEqual(try job(#","pausing":false,"can_pause":true,"paused":false,"stopping":true"#), .stopping)

        let r = try LT.decoder.decode(JobResult.self, from: Data(
            #"{"kind":"commit","ok":false,"stopped":true,"message":"Stopped.","finished":5,"data":null}"#.utf8))
        XCTAssertEqual(r.stopped, true)
        let up = try LT.decoder.decode(UploadJobData.self, from: Data(
            #"{"files":1,"bytes_in":1,"bytes_stored":1,"blobs_written":1,"version":2,"left_out":[{"path":"/a/b.txt","reason":"permission denied"},{"path":"/a/c","reason":"x"}]}"#.utf8))
        XCTAssertEqual(LeftOut.summary(up.leftOut ?? []), "b.txt (permission denied) and 1 more")
        XCTAssertNil(LeftOut.summary([]))
    }

    func testTagChangesCountAndLeftOutFilesDoNot() throws {
        let tags = try LT.decoder.decode(ChangeSet.self, from: Data(#"{"attrs_changed":["/a.txt"]}"#.utf8))
        XCTAssertFalse(tags.isEmpty)
        XCTAssertEqual(tags.destructiveCount, 0)
        let left = try LT.decoder.decode(ChangeSet.self, from: Data(#"{"left_out":[{"path":"/a","reason":"r"}]}"#.utf8))
        XCTAssertTrue(left.isEmpty)
        XCTAssertEqual(left.leftOut.count, 1)
    }

    /// Folders and metadata are changes of their own. What is passed over is listed, no more.
    func testFoldersAndMetadataCount() throws {
        func set(_ json: String) throws -> ChangeSet {
            try LT.decoder.decode(ChangeSet.self, from: Data(json.utf8))
        }
        for one in [#"{"dirs_deleted":["/a"]}"#, #"{"dirs_purged":["/a"]}"#, #"{"dirs_restored":["/a"]}"#,
                    #"{"restored":[{"path":"/a","size":1,"sha512":"x"}]}"#,
                    #"{"meta_changed":[{"path":"/a","folder":false,"old_mode":420,"new_mode":493,"old_mtime":1600000000,"new_mtime":1600000000}]}"#]
        {
            let c = try set(one)
            XCTAssertFalse(c.isEmpty, one)
            XCTAssertEqual(c.destructiveCount, 0, one)
        }
        let m = try set(#"{"meta_changed":[{"path":"/a","folder":true,"old_mode":420,"new_mode":493,"old_mtime":1600000000,"new_mtime":1700000000}]}"#).metaChanged[0]
        XCTAssertTrue(m.detail.hasPrefix("permissions 644 → 755, date "), m.detail)
        let s = try set(#"{"skipped":[{"path":"/x/._d","folder":true,"reason":"r"},{"path":"/x/._f","folder":false,"reason":"r"}]}"#)
        XCTAssertTrue(s.isEmpty)
        XCTAssertEqual(s.skipped.map(\.detail), ["whole folder: r", "r"])
        // An older mount sends none of these.
        XCTAssertTrue(try set("{}").isEmpty)
    }

    /// Two deletions at one path are two rows, and each request names its own.
    func testEachDeletedItemIsNamedExactly() throws {
        let r = try LT.decoder.decode(DeletedReply.self, from: Data(
            #"{"items":[{"path":"/w/a","folder":false,"files":1,"bytes":3,"deleted_at":1600000001,"uid":-9223372036854775807,"restore_first":{"path":"/w","uid":9007199254740993,"deleted_at":1600000002}},{"path":"/w/a","folder":false,"files":1,"bytes":3,"deleted_at":1600000001,"uid":9223372036854775807,"restore_first":null}]}"#.utf8))
        XCTAssertEqual(r.items.map(\.uid), [-9223372036854775807, 9223372036854775807])
        XCTAssertNotEqual(r.items[0].id, r.items[1].id)
        // No digit is lost on the way, though these do not fit into a Double.
        XCTAssertEqual(r.items[0].restoreFirst?.uid, 9007199254740993)
        XCTAssertNil(r.items[1].restoreFirst)
        let sent = String(decoding: try ControlRequest.restore(r.items[1]).json(), as: UTF8.self)
        XCTAssertTrue(sent.contains(#""uid":9223372036854775807"#), sent)
        XCTAssertTrue(sent.contains(#""deleted_at":1600000001"#), sent)
        XCTAssertFalse(sent.contains("to_top"), sent)
        let top = String(decoding: try ControlRequest.restore(r.items[0], toTop: true).json(), as: UTF8.self)
        XCTAssertTrue(top.contains(#""to_top":true"#), top)

        // An older mount gives no identity: then it is the most recent one at the path.
        let old = try LT.decoder.decode(DeletedReply.self, from: Data(
            #"{"items":[{"path":"/a","folder":false,"files":1,"bytes":3,"deleted_at":5}]}"#.utf8)).items[0]
        let plain = ControlRequest.restore(old)
        XCTAssertNil(plain.uid)
        XCTAssertNil(plain.deletedAt)
        XCTAssertEqual(plain.path, "/a")
    }

    func testWhatIsSaidAboutARestoredItem() throws {
        let item = try LT.decoder.decode(DeletedReply.self, from: Data(
            #"{"items":[{"path":"/w/a","folder":false,"files":1,"bytes":3,"deleted_at":5,"uid":7}]}"#.utf8)).items[0]
        XCTAssertEqual(item.said(restoredAt: "/w/a", toTop: false), "Restored a.")
        XCTAssertEqual(item.said(restoredAt: "/a", toTop: true), "Restored a into the top folder.")
        XCTAssertEqual(item.said(restoredAt: "/a (restored 5)", toTop: true),
                       "Restored as /a (restored 5): something else now has the old name.")
    }

    /// Nobody is told that earlier words stopped working if that is not known.
    func testWhatIsSaidAboutEarlierWords() throws {
        func answer(_ json: String) throws -> KitConfirmation {
            try LT.decoder.decode(KitConfirmation.self, from: Data(json.utf8))
        }
        let none = try answer(#"{"confirmed":true,"earlier_words":"none"}"#)
        XCTAssertNil(none.aboutEarlierWords)
        XCTAssertTrue(none.onlyTheseWords)
        let stopped = try answer(#"{"confirmed":true,"earlier_words":"stopped"}"#)
        XCTAssertEqual(stopped.aboutEarlierWords, "Earlier recovery words no longer open this vault.")
        XCTAssertTrue(stopped.onlyTheseWords)
        for unsure in [#"{"confirmed":true,"earlier_words":"unconfirmed"}"#, #"{"confirmed":true}"#,
                       #"{"confirmed":true,"earlier_words":"something new"}"#]
        {
            let r = try answer(unsure)
            XCTAssertFalse(r.onlyTheseWords, unsure)
            XCTAssertTrue(r.aboutEarlierWords?.contains("cannot confirm") ?? false, unsure)
        }
    }

    func testCleanUpSaysThatTheRepackingWasLeftOut() throws {
        let j = #"{"purged":1,"blobs_deleted":0,"blobs_written":0,"bytes_moved":0,"files_verified":0"#
        XCTAssertEqual(try LT.decoder.decode(CleanupJobData.self, from: Data((j + #","repack_left_out":true}"#).utf8)).repackLeftOut, true)
        XCTAssertNil(try LT.decoder.decode(CleanupJobData.self, from: Data((j + "}").utf8)).repackLeftOut)
    }

    func testInternetModes() throws {
        // The older name of Normal, and the three new names.
        XCTAssertEqual(InternetMode(status: "standard"), .normal)
        XCTAssertEqual(InternetMode(status: "fast"), .fast)
        XCTAssertEqual(InternetMode(status: "something new"), .normal)
        // Fast is the one meant for 1 Gbps, Slow the gentlest.
        XCTAssertEqual(InternetMode.fast.downloads, 16)
        XCTAssertEqual(InternetMode.fast.uploads, 8)
        XCTAssertLessThan(InternetMode.slow.downloads, InternetMode.normal.downloads)
        XCTAssertEqual(InternetMode.slow.uploads, 1)
        for m in InternetMode.allCases { XCTAssertFalse(m.details.isEmpty) }
        // The request carries the mode's name, and the mount gets it as a flag.
        let req = try JSONSerialization.jsonObject(with: LT.encoder.encode(ControlRequest.mode(.fast))) as! [String: Any]
        XCTAssertEqual(req["cmd"] as? String, "mode")
        XCTAssertEqual(req["mode"] as? String, "fast")
        XCTAssertNil(req["slow"])
        let args = MountOptions(mode: .slow).arguments(mountpoint: URL(fileURLWithPath: "/m"))
        XCTAssertEqual(Array(args.drop { $0 != "--mode" }.prefix(2)), ["--mode", "slow"])
        // A newer mount reports what the mode allows, and free disk space.
        let json = """
        {"mountpoint":"/m","mode":"fast","downloads_at_once":16,"uploads_at_once":8,
         "zip_folders":true,"vault_version":5,
         "staged_items":0,"staged_bytes":0,"local_only_items":0,"committing":false,
         "ram":{"bytes":1,"cap":2,"entries":3,"hits":4,"misses":5},
         "ssd":{"bytes":1,"cap":2,"pages":3,"pinned_pages":4,"pinned_bytes":5,"hits":6,"misses":7,
                "disk_free":123},
         "transfer":{"bytes_downloaded":1,"requests":2,"prefetched_pages":3}}
        """
        let st = try LT.decoder.decode(MountStatus.self, from: Data(json.utf8))
        XCTAssertEqual(st.internetMode, .fast)
        XCTAssertEqual(st.downloadsAtOnce, 16)
        XCTAssertEqual(st.ssd.diskFree, 123)
    }

    func testPendingWorkAndWriterDecode() throws {
        let json = """
        {"mountpoint":"/m","mode":"standard","zip_folders":true,"vault_version":5,
         "staged_items":0,"staged_bytes":0,"local_only_items":0,"committing":false,
         "ram":{"bytes":1,"cap":2,"entries":3,"hits":4,"misses":5},
         "ssd":{"bytes":1,"cap":2,"pages":3,"pinned_pages":4,"pinned_bytes":5,"hits":6,"misses":7},
         "transfer":{"bytes_downloaded":1,"requests":2,"prefetched_pages":3},
         "pending":{"publish_version":6,"cleanup_objects":2,"repair_interrupted":false},
         "this_mac_writes":false}
        """
        let st = try LT.decoder.decode(MountStatus.self, from: Data(json.utf8))
        XCTAssertTrue(st.hasPending)
        XCTAssertTrue(st.readOnly)
        XCTAssertEqual(st.pending?.publishVersion, 6)
        XCTAssertTrue(st.pending?.resumable ?? false)
        XCTAssertEqual(st.pending?.summary, "an upload was not published, 2 old objects still to remove")
        let repairOnly = PendingWork(publishVersion: nil, cleanupObjects: 0, repairInterrupted: true)
        XCTAssertFalse(repairOnly.isEmpty)
        XCTAssertFalse(repairOnly.resumable, "an interrupted repair is finished from Repair")

        let plan = #"{"token":18446744073709551557,"empty":false,"publish_version":6,"remote_version":5,"removals":1,"removal_bytes":1048576,"summary":"1 added","diff":"+ /a","changes":{"operation":"resume","added":[{"path":"/a","size":3,"sha512":null}]}}"#
        let r = try LT.decoder.decode(ResumePlanReply.self, from: Data(plan.utf8))
        XCTAssertEqual(r.token, 18_446_744_073_709_551_557)
        XCTAssertEqual(r.changes.added.first?.path, "/a")
        let take = #"{"this_mac_writes":false,"writer_recorded":true,"other_busy_until":1767000000,"version":9,"token":1}"#
        let t = try LT.decoder.decode(TakeoverPlanReply.self, from: Data(take.utf8))
        XCTAssertEqual(t.otherBusyUntil, 1_767_000_000)
    }

    /// What Google Sees with another vault's file in the folder: an older mount sent `what: null`,
    /// which once made the whole page fail to load.
    func testInspectReplyWithAnotherVaultsFile() throws {
        let old = #"{"service":"Google Drive","items":[{"name":"a","size":1048576,"what":"lease"},{"name":"b","size":1048576,"what":null}]}"#
        let r = try LT.decoder.decode(InspectReply.self, from: Data(old.utf8))
        XCTAssertTrue(r.items[0].isOurs)
        XCTAssertEqual(r.items[0].label, "lease")
        XCTAssertFalse(r.items[1].isOurs)
        XCTAssertTrue(r.items[1].label.hasPrefix("Another vault"))
        let new = #"{"service":"Google Drive","items":[{"name":"b","size":1048576,"what":"not this vault's","ours":false}]}"#
        let n = try LT.decoder.decode(InspectReply.self, from: Data(new.utf8))
        XCTAssertFalse(n.items[0].isOurs)
    }

    func testVaultListDecodes() throws {
        let json = #"{"vaults":[{"id":"0b9e92e583e069b9","backend":"drive","created_at":1,"default":true,"dir":"/x","quick_unlock":false,"mounted":null}]}"#
        let r = try LT.decoder.decode(VaultsReply.self, from: Data(json.utf8))
        XCTAssertEqual(r.vaults.first?.isDefault, true)
        XCTAssertEqual(r.vaults.first?.shortId, "0b9e92e5")
        XCTAssertEqual(r.vaults.first?.backendLabel, "Google Drive")
    }

    /// On a disk nobody but the person empties the trash, so the app has to say where it is.
    func testWhereTheTrashIs() {
        XCTAssertEqual(TrashPlace(of: "drive").name, "the Drive trash")
        XCTAssertEqual(TrashPlace(of: "drive").about, "Google Drive empties its trash after 30 days.")
        let disk = TrashPlace(of: "local:/Volumes/USB Disk")
        XCTAssertEqual(disk.name, "the folder LockTight/Trash")
        XCTAssertTrue(disk.about.contains("/Volumes/USB Disk/LockTight/Trash. It takes up space"))
    }

    func testVaultTitles() throws {
        let json = #"{"vaults":[{"id":"0b9e92e583e069b9","name":"Family photos","backend":"drive","created_at":1,"default":true,"dir":"/x","quick_unlock":false,"mounted":null},{"id":"5e0a71c4aaaaaaaa","name":null,"backend":"drive","created_at":1,"default":false,"dir":"/y","quick_unlock":false,"mounted":null}]}"#
        let v = try LT.decoder.decode(VaultsReply.self, from: Data(json.utf8)).vaults
        XCTAssertEqual(v.map(\.title), ["Family photos", "Vault 5e0a71c4"])
        XCTAssertEqual(v.map(\.titleWithId), ["Family photos (0b9e92e5)", "Vault 5e0a71c4"])
    }

    /// Exit status 3 means Google signed LockTight out; the app then shows its sign-in card.
    func testSignedOutIsToldApart() {
        let out = CLIResult(status: 3, stdout: Data(), stderr: "error: Google signed LockTight out on this Mac\n")
        XCTAssertEqual(out.failure, .signedOut("Google signed LockTight out on this Mac"))
        XCTAssertThrowsError(try out.lastJSON(JSONValue.self)) { XCTAssertEqual($0 as? LTError, out.failure) }
        let other = CLIResult(status: 1, stdout: Data(), stderr: "error: wrong passphrase\n")
        XCTAssertEqual(other.failure, .cli("wrong passphrase"))
        // Exit status 8: the app asks for the key file's own passphrase.
        let key = CLIResult(status: 8, stdout: Data(), stderr: "error: this key file is protected\n")
        XCTAssertEqual(key.failure, .keyPassphraseNeeded("this key file is protected"))
    }

    func testWhatARunningUploadWaitsFor() throws {
        XCTAssertNil(TransferWait(offlineSince: nil, needsSignIn: nil))
        XCTAssertNil(TransferWait(offlineSince: nil, needsSignIn: false))
        XCTAssertEqual(TransferWait(offlineSince: 100, needsSignIn: false),
                       .internet(since: Date(timeIntervalSince1970: 100)))
        XCTAssertEqual(TransferWait(offlineSince: 100, needsSignIn: true), .signIn)
        let line = #"{"event":"progress","phase":"uploading","bytes_read":1,"total_bytes":2,"bytes_uploaded":1,"bytes_downloaded":0,"files_done":0,"total_files":1,"can_pause":true,"pausing":false,"paused":false,"stopping":false,"offline_since":null,"needs_sign_in":true}"#
        XCTAssertEqual(BackupProgress.parse(line)?.wait, .signIn)
    }

    func testMountEvents() {
        XCTAssertEqual(MountEvent.parse(#"{"event":"mounted","mountpoint":"/m","socket":"/s","pid":42}"#),
                       .mounted(mountpoint: "/m", socket: "/s", pid: 42))
        XCTAssertEqual(MountEvent.parse(#"{"event":"unmounted","reason":"app closed","staged_items":2}"#),
                       .unmounted(reason: "app closed", stagedItems: 2))
        XCTAssertNil(MountEvent.parse("not json"))
    }

    func testCLIErrorMessage() {
        XCTAssertEqual(CLIResult.errorMessage(stderr: "noise\nerror: wrong passphrase\n  hint: try again\n", status: 1),
                       "wrong passphrase\nhint: try again")
        XCTAssertEqual(CLIResult.errorMessage(stderr: "", status: 3), "locktight exited with status 3")
    }

    func testSecretsCannotSmuggleExtraLines() throws {
        XCTAssertThrowsError(try CLI.secretBlock(["PASSPHRASE": "a\nQUICK_KEY=00"]))
        XCTAssertEqual(String(decoding: try CLI.secretBlock(["PASSPHRASE": "p w"]), as: UTF8.self),
                       "PASSPHRASE=p w\n\n")
    }

    func testFormatting() {
        XCTAssertEqual(Fmt.bytes(512), "512 B")
        XCTAssertEqual(Fmt.bytes(5_001_000), "4.77 MiB")
        XCTAssertEqual(Fmt.duration(20), "under a minute")
        XCTAssertEqual(Fmt.duration(7800), "about 2 h 10 min")
        XCTAssertEqual(CacheChoices.cliSize(512 << 20), "512MiB")
        XCTAssertEqual(CacheChoices.cliSize(10 << 30), "10GiB")
    }
}

final class PolicyTests: XCTestCase {
    func testMeteredNetworksPauseAndResumeTheCheck() {
        let hotspot = NetworkState(expensive: true)
        let lowData = NetworkState(constrained: true)
        let home = NetworkState()
        typealias P = MeteredCheckPolicy
        XCTAssertEqual(P.action(network: hotspot, allowMetered: false, checkRunning: true,
                                waiting: false, otherJob: false), .pause)
        XCTAssertEqual(P.action(network: lowData, allowMetered: false, checkRunning: true,
                                waiting: false, otherJob: false), .pause)
        XCTAssertEqual(P.action(network: hotspot, allowMetered: true, checkRunning: true,
                                waiting: false, otherJob: false), .none, "the user allowed it")
        XCTAssertEqual(P.action(network: home, allowMetered: false, checkRunning: true,
                                waiting: false, otherJob: false), .none)
        XCTAssertEqual(P.action(network: home, allowMetered: false, checkRunning: false,
                                waiting: true, otherJob: false), .resume)
        XCTAssertEqual(P.action(network: home, allowMetered: false, checkRunning: false,
                                waiting: true, otherJob: true), .none, "waits for the other job")
        XCTAssertEqual(P.action(network: NetworkState(online: false), allowMetered: false,
                                checkRunning: false, waiting: true, otherJob: false), .none)
        XCTAssertEqual(P.action(network: hotspot, allowMetered: false, checkRunning: false,
                                waiting: true, otherJob: false), .none, "still metered")
        XCTAssertEqual(P.action(network: home, allowMetered: false, checkRunning: false,
                                waiting: false, otherJob: false), .none, "nothing was paused")
        XCTAssertTrue(hotspot.metered && lowData.metered && !home.metered)
    }

    func testAutoLockRunsFromUnlockAndWaitsForJobs() {
        let p = AutoLockPolicy(minutes: 15)
        func step(_ minutes: Double, job: Bool = false, _ use: FolderUse? = nil) -> AutoLockPolicy.Step {
            p.step(openFor: minutes * 60, jobRunning: job, use: use)
        }
        XCTAssertEqual(step(9), .open)
        XCTAssertEqual(step(10), .soon, "the person is told five minutes before")
        XCTAssertEqual(step(14.9), .soon)
        XCTAssertEqual(step(15), .lock)
        XCTAssertEqual(step(16, job: true), .wait(.job), "a running upload postpones the lock")
        XCTAssertEqual(step(60 * 60, job: true), .wait(.job), "however long it takes")
        XCTAssertEqual(AutoLockPolicy(minutes: nil).step(openFor: 1e9, jobRunning: false, use: nil), .open)
        // It does not go by the date, which somebody can change while the vault is open.
        let w = Stopwatch()
        usleep(20_000)
        XCTAssertGreaterThanOrEqual(w.elapsed, 0.02)
        XCTAssertLessThan(w.elapsed, 60)
        XCTAssertEqual(AutoLockPolicy.label(240), "4 hours")
        XCTAssertEqual([15, 60, 240].map { AutoLockPolicy(minutes: $0).another },
                       ["for another 15 minutes", "for another hour", "for another 4 hours"])
    }

    /// A copy in the LockTight folder is not cut off by the timer. What only looks like one does
    /// not keep the vault open for good.
    func testAutoLockWaitsForCopies() throws {
        let p = AutoLockPolicy(minutes: 60)
        func step(_ hours: Double, _ use: FolderUse?) -> AutoLockPolicy.Step {
            p.step(openFor: hours * 3600, jobRunning: false, use: use)
        }
        XCTAssertEqual(step(1, FolderUse(writtenAgo: 3)), .wait(.copy))
        XCTAssertEqual(step(1, FolderUse(readAgo: 59, writtenAgo: 4000)), .wait(.copy))
        XCTAssertEqual(step(1, FolderUse(readAgo: 60, writtenAgo: 60)), .lock)
        XCTAssertEqual(step(1, FolderUse()), .lock)
        XCTAssertEqual(step(12.9, FolderUse(readAgo: 0)), .wait(.copy))
        XCTAssertEqual(step(13, FolderUse(readAgo: 0)), .lock)
        XCTAssertEqual(step(0.95, FolderUse(readAgo: 0)), .soon)
        // Offline files: a piece can take minutes, and nothing comes without a connection.
        XCTAssertEqual(step(1, FolderUse(offlineLeft: 9, offlineAgo: 200)), .wait(.download))
        XCTAssertEqual(step(1, FolderUse(offlineLeft: 9, offlineAgo: 300)), .lock)
        XCTAssertEqual(step(13, FolderUse(offlineLeft: 9, offlineAgo: 0)), .lock)
        // By hand it is over sooner.
        XCTAssertFalse(FolderUse(readAgo: 10).copying(within: FolderUse.quietByHand))
        XCTAssertTrue(FolderUse(writtenAgo: 9).copying(within: FolderUse.quietByHand))
        XCTAssertFalse(FolderUse(offlineLeft: 9, offlineAgo: 0).copying(), "it goes on after the next unlock")
        // As the vault says it.
        let use = try LT.decoder.decode(FolderUse.self, from: Data(#"{"read_ago":2,"offline_left":5000,"offline_ago":1}"#.utf8))
        XCTAssertEqual(use, FolderUse(readAgo: 2, offlineLeft: 5000, offlineAgo: 1))

        // Without an answer, the last one gets older. A vault that hangs is locked, whatever it did.
        let copy = FolderUse(writtenAgo: 2), get = FolderUse(offlineLeft: 9, offlineAgo: 1)
        XCTAssertEqual(p.step(openFor: 3700, jobRunning: false, use: copy, silentFor: 50), .wait(.copy))
        XCTAssertEqual(p.step(openFor: 3700, jobRunning: false, use: copy, silentFor: 58), .lock)
        XCTAssertEqual(p.step(openFor: 3700, jobRunning: false, use: get, silentFor: 298), .wait(.download))
        XCTAssertEqual(p.step(openFor: 3700, jobRunning: false, use: get, silentFor: 299), .lock)
        XCTAssertEqual(p.step(openFor: 3700, jobRunning: true, use: nil, silentFor: 599), .wait(.job))
        XCTAssertEqual(p.step(openFor: 3700, jobRunning: true, use: copy, silentFor: 600), .lock)
        XCTAssertEqual(p.step(openFor: 3500, jobRunning: true, use: copy, silentFor: 900), .soon)
        XCTAssertFalse(copy.later(by: 8).copying(within: FolderUse.quietByHand))
        XCTAssertEqual(copy.later(by: 0), copy)
        XCTAssertLessThan(AwakeStopwatch().elapsed, 5)
    }

    func testVaultProcess() throws {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/bin/sleep")
        p.arguments = ["30"]
        try p.run()
        let known = try XCTUnwrap(VaultProcess(pid: p.processIdentifier))
        XCTAssertEqual(known.state, .running)
        XCTAssertFalse(known.waitForEnd(0.1))
        p.terminate()
        XCTAssertTrue(known.waitForEnd(5))
        XCTAssertNil(VaultProcess(pid: p.processIdentifier))
        XCTAssertNil(VaultProcess(pid: 0))
    }

    /// "macOS did not say" is not "it has ended": the vault's keys may still be in memory.
    func testUnknownIsNotLocked() throws {
        let start = VaultProcess.Start(seconds: 7, microseconds: 1)
        let answer = Answers()
        let look: @Sendable (Int32) -> VaultProcess.Lookup = { _ in answer.next }

        answer.next = .found(start)
        let known = try XCTUnwrap(VaultProcess(pid: 4711, look: look))
        XCTAssertEqual(known.state, .running)
        answer.next = .failed
        XCTAssertEqual(known.state, .unknown)
        XCTAssertFalse(known.waitForEnd(0.1))
        XCTAssertFalse(VaultLock.atOnce(socketPath: nil, process: known, within: 0.1))
        // Its number went to another process, or to none.
        answer.next = .found(.init(seconds: 8, microseconds: 1))
        XCTAssertEqual(known.state, .ended)
        answer.next = .none
        XCTAssertTrue(known.waitForEnd(0.1))

        // Asked first while macOS did not say: it counts as there until nothing has its number.
        answer.next = .failed
        let unsure = try XCTUnwrap(VaultProcess(pid: 4711, look: look))
        XCTAssertEqual(unsure.state, .unknown)
        answer.next = .found(start)
        XCTAssertEqual(unsure.state, .unknown)
        XCTAssertFalse(VaultLock.atOnce(socketPath: nil, process: unsure, within: 0.1))
        answer.next = .none
        XCTAssertEqual(unsure.state, .ended)
    }

    private final class Answers: @unchecked Sendable { var next = VaultProcess.Lookup.none }

    func testVolumeListed() {
        XCTAssertEqual(VaultVolume.isListed(at: "/"), false, "the start volume is not LockTight's")
        XCTAssertEqual(VaultVolume.isListed(at: "/tmp/no such folder"), false)
        XCTAssertEqual(MountEvent.parse(#"{"event":"volume_left","mountpoint":"/a","error":"busy"}"#),
                       .volumeLeft(mountpoint: "/a", why: "busy"))
    }

    func testRecoveryWordsState() throws {
        func vault(_ kit: String) throws -> VaultEntry {
            try LT.decoder.decode(VaultEntry.self, from: Data("""
                {"id":"ab","backend":"drive","created_at":0,"default":true,"dir":"/tmp","quick_unlock":false,"mounted":null\(kit)}
                """.utf8))
        }
        XCTAssertEqual(try vault(#","kit":"confirmed""#).kit, .confirmed)
        XCTAssertEqual(try vault(#","kit":"unfinished""#).kit, .unfinished)
        XCTAssertEqual(try vault(#","kit":"unknown""#).kit, .unknown)
        XCTAssertNil(try vault("").kit)
        XCTAssertEqual(String(decoding: try ControlRequest.confirmKit(words: "a b").json(), as: UTF8.self),
                       #"{"cmd":"confirm_kit","words":"a b"}"#)
        // Automatic uploads wait, and say why.
        let online = NetworkState(online: true)
        XCTAssertEqual(AutoUploadPolicy.decide(unlocked: true, staged: 1, jobRunning: false, network: online,
                                               allowMetered: false), .run)
        guard case .wait(let why) = AutoUploadPolicy.decide(unlocked: true, staged: 1, jobRunning: false, network: online,
                                                            allowMetered: false, needsKit: true)
        else { return XCTFail("it does not wait") }
        XCTAssertTrue(why.contains("recovery words"))
    }

    func testProblemLog() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("lt-problems-\(getpid())")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let log = ProblemLog(folder: dir)
        XCTAssertEqual(log.lines(), [])
        ProblemLog(folder: dir.appendingPathComponent("not there")).begin("LockTight 1")
        XCTAssertFalse(FileManager.default.fileExists(atPath: dir.appendingPathComponent("not there").path))

        let t = Date(timeIntervalSince1970: 1_798_329_600)
        log.begin("LockTight 1.0.0 (build 1), commit a", now: t)
        log.begin("LockTight 1.0.0 (build 1), commit a", now: t)
        XCTAssertEqual(log.lines(), ["2026-12-27T00:00:00Z LockTight 1.0.0 (build 1), commit a"])
        let file = dir.appendingPathComponent("problems.log")
        XCTAssertEqual(try FileManager.default.attributesOfItem(atPath: file.path)[.posixPermissions] as? Int, 0o600)
        // An update, and after the log was full.
        log.begin("LockTight 1.0.0 (build 2), commit b", now: t)
        XCTAssertEqual(log.lines().count, 2)
        try FileManager.default.moveItem(at: file, to: dir.appendingPathComponent("problems.old"))
        log.begin("LockTight 1.0.0 (build 2), commit b", now: t)
        XCTAssertEqual(log.lines().count, 2)
        log.begin("LockTight 1.0.0 (build 1), commit a", now: t)
        XCTAssertEqual(log.lines(limit: 1), ["2026-12-27T00:00:00Z LockTight 1.0.0 (build 1), commit a"])
        XCTAssertEqual(log.lines().count, 3)

        var r = ProblemReport()
        r.add("Version", "1")
        r.add("Not known", nil)
        r.add("State", "locked")
        XCTAssertTrue(r.text(now: t).contains("Version  1\nState    locked\n"))
        XCTAssertTrue(r.text(now: t).contains("None noted."))
        r.problems = log.lines()
        XCTAssertTrue(r.text(now: t).hasSuffix("commit a\n"))
        XCTAssertEqual(crashReports(in: dir).count, 0)
        try Data().write(to: dir.appendingPathComponent("LockTight-2026.ips"))
        XCTAssertEqual(crashReports(in: dir).count, 1)
        XCTAssertNotNil(crashReports(in: dir).newest)
    }

    func testSleepLock() {
        XCTAssertEqual(SleepLock.now.action(busy: true), .lock)
        XCTAssertEqual(SleepLock.now.action(busy: false), .lock)
        XCTAssertEqual(SleepLock.afterJob.action(busy: true), .lockWhenIdle)
        XCTAssertEqual(SleepLock.afterJob.action(busy: false), .lock)
        XCTAssertEqual(SleepLock.never.action(busy: false), .nothing)
    }

    func testRecoveryWordConfirmation() {
        let words = (1...24).map { "w\($0)" }
        let pos = RecoveryKit.confirmationPositions()
        XCTAssertEqual(pos.count, 3)
        XCTAssertEqual(Set(pos).count, 3)
        XCTAssertTrue(RecoveryKit.confirm(words: words, positions: pos, answers: pos.map { " W\($0 + 1) " }))
        XCTAssertFalse(RecoveryKit.confirm(words: words, positions: pos, answers: ["x", "y", "z"]))
        XCTAssertEqual(RecoveryKit.cleanWords("1. Apple\n2) banana  3 cherry"), ["apple", "banana", "cherry"])
        XCTAssertNotNil(RecoveryKit.qrImage(words.joined(separator: " ")))
    }
}

final class QuickUnlockTests: XCTestCase {
    var dir: URL!

    override func setUp() {
        dir = FileManager.default.temporaryDirectory.appendingPathComponent("lt-quick-\(UUID().uuidString)")
    }

    override func tearDown() {
        try? FileManager.default.removeItem(at: dir)
    }

    func testRoundTripAndBinding() throws {
        let store = QuickUnlockStore(folder: dir, keys: SoftwareKeys())
        let key = String(repeating: "ab", count: 32)
        try store.save(vaultId: "v1", quickKey: key)
        XCTAssertTrue(store.exists(vaultId: "v1"))
        XCTAssertEqual(try store.load(vaultId: "v1", reason: "test"), key)

        // The file is private and holds neither the key nor its hex.
        let path = dir.appendingPathComponent("quick-v1.json").path
        let attrs = try FileManager.default.attributesOfItem(atPath: path)
        XCTAssertEqual((attrs[.posixPermissions] as? NSNumber)?.intValue, 0o600)
        let raw = try Data(contentsOf: URL(fileURLWithPath: path))
        XCTAssertNil(String(decoding: raw, as: UTF8.self).range(of: key))

        // A file copied to another vault's name does not open there.
        try FileManager.default.copyItem(atPath: path, toPath: dir.appendingPathComponent("quick-v2.json").path)
        XCTAssertThrowsError(try store.load(vaultId: "v2", reason: "test"))

        store.remove(vaultId: "v1")
        XCTAssertFalse(store.exists(vaultId: "v1"))
    }

    func testTamperedBoxIsRefused() throws {
        let store = QuickUnlockStore(folder: dir, keys: SoftwareKeys())
        try store.save(vaultId: "v1", quickKey: String(repeating: "01", count: 32))
        let url = dir.appendingPathComponent("quick-v1.json")
        var s = try JSONDecoder().decode(QuickUnlockStore.Sealed.self, from: Data(contentsOf: url))
        s.box[s.box.count - 1] ^= 1
        try JSONEncoder().encode(s).write(to: url)
        XCTAssertThrowsError(try store.load(vaultId: "v1", reason: "test"))
    }

    func testRejectsMalformedKeys() {
        let store = QuickUnlockStore(folder: dir, keys: SoftwareKeys())
        XCTAssertThrowsError(try store.save(vaultId: "v", quickKey: "abc"))
        XCTAssertThrowsError(try store.save(vaultId: "v", quickKey: String(repeating: "zz", count: 32)))
    }
}

final class BackupScheduleTests: XCTestCase {
    var cal: Calendar = {
        var c = Calendar(identifier: .gregorian)
        c.timeZone = TimeZone(identifier: "America/New_York")!
        return c
    }()

    func date(_ s: String) -> Date {
        let f = DateFormatter()
        f.calendar = cal
        f.timeZone = cal.timeZone
        f.dateFormat = "yyyy-MM-dd HH:mm"
        return f.date(from: s)!
    }

    func testSlots() {
        // 2026-12-19 is a Saturday.
        XCTAssertEqual(BackupSchedule.lastSlot("daily", now: date("2026-12-19 10:00"), calendar: cal), date("2026-12-19 03:00"))
        XCTAssertEqual(BackupSchedule.lastSlot("daily", now: date("2026-12-19 02:59"), calendar: cal), date("2026-12-18 03:00"))
        XCTAssertEqual(BackupSchedule.lastSlot("weekly", now: date("2026-12-19 10:00"), calendar: cal), date("2026-12-13 03:00"))
        XCTAssertEqual(BackupSchedule.lastSlot("weekly", now: date("2026-12-20 03:00"), calendar: cal), date("2026-12-20 03:00"))
        XCTAssertEqual(BackupSchedule.nextSlot("weekly", after: date("2026-12-19 10:00"), calendar: cal), date("2026-12-20 03:00"))
        XCTAssertEqual(BackupSchedule.nextSlot("daily", after: date("2026-12-19 10:00"), calendar: cal), date("2026-12-20 03:00"))
        // Across the clocks going forward (2027-03-14 in New York): still 03:00 local time.
        XCTAssertEqual(BackupSchedule.lastSlot("daily", now: date("2027-03-14 12:00"), calendar: cal), date("2027-03-14 03:00"))
    }

    func testDue() {
        let now = date("2026-12-19 10:00")
        XCTAssertTrue(BackupSchedule.isDue("weekly", lastSuccess: nil, lastAttempt: nil, now: now, calendar: cal))
        XCTAssertFalse(BackupSchedule.isDue("weekly", lastSuccess: date("2026-12-14 09:00"), lastAttempt: nil, now: now, calendar: cal))
        XCTAssertTrue(BackupSchedule.isDue("weekly", lastSuccess: date("2026-12-12 09:00"), lastAttempt: nil, now: now, calendar: cal),
                      "Sunday's slot was missed (the Mac was asleep): run now")
        XCTAssertTrue(BackupSchedule.isDue("daily", lastSuccess: date("2026-12-18 22:00"), lastAttempt: nil, now: now, calendar: cal))
        // A failed attempt 10 minutes ago waits an hour before trying again.
        XCTAssertFalse(BackupSchedule.isDue("daily", lastSuccess: date("2026-12-18 03:00"), lastAttempt: date("2026-12-19 09:50"), now: now, calendar: cal))
        XCTAssertTrue(BackupSchedule.isDue("daily", lastSuccess: date("2026-12-18 03:00"), lastAttempt: date("2026-12-19 08:50"), now: now, calendar: cal))
        // This Mac's clock was years ahead when it last backed up, or tried to.
        let wrong = date("2031-01-01 03:00")
        XCTAssertTrue(BackupSchedule.isDue("weekly", lastSuccess: wrong, lastAttempt: wrong, now: now, calendar: cal))
        XCTAssertFalse(BackupSchedule.isDue("weekly", lastSuccess: wrong, lastAttempt: date("2026-12-19 09:50"), now: now, calendar: cal))
    }

    func testLongOverdue() {
        let now = date("2026-12-19 10:00")
        func days(_ schedule: String, _ last: String?) -> Int? {
            BackupSchedule.overdueDays(schedule, lastSuccess: last.map(date), now: now)
        }
        XCTAssertNil(days("daily", "2026-12-16 11:00"))
        XCTAssertEqual(days("daily", "2026-12-16 09:00"), 3)
        XCTAssertNil(days("weekly", "2026-12-06 03:00"))
        XCTAssertEqual(days("weekly", "2026-12-05 09:00"), 14)
        XCTAssertNil(days("daily", nil), "the page says that nothing was backed up yet")
        XCTAssertNil(days("daily", "2031-01-01 03:00"), "a wrong clock says nothing")
    }

    func testPolicy() {
        let ok = NetworkState()
        XCTAssertEqual(BackupRunPolicy.scheduled(network: ok, onACPower: true, driveTarget: true, targetAvailable: true), .run)
        if case .run = BackupRunPolicy.scheduled(network: NetworkState(expensive: true), onACPower: true, driveTarget: true, targetAvailable: true) {
            XCTFail("a hotspot must wait")
        }
        if case .run = BackupRunPolicy.scheduled(network: ok, onACPower: false, driveTarget: true, targetAvailable: true) {
            XCTFail("battery must wait")
        }
        // A backup disk doesn't care about the network, but must be connected.
        XCTAssertEqual(BackupRunPolicy.scheduled(network: NetworkState(online: false), onACPower: true, driveTarget: false, targetAvailable: true), .run)
        XCTAssertEqual(BackupRunPolicy.scheduled(network: ok, onACPower: true, driveTarget: false, targetAvailable: false),
                       .wait("the backup disk isn't connected"))
    }

    func testAStoppedBackupWaitsForItsNextTime() throws {
        func status(_ last: String, success: String) throws -> BackupStatus {
            try LT.decoder.decode(BackupStatus.self, from: Data(#"""
                {"set":"main","backup_id":"X","target":"drive","folders":[],"excludes":[],"schedule":"daily",
                 "versions":[],"blobs":0,"stored_bytes":0,"last_run":\#(last),"last_success_at":\#(success),
                 "key_saved_path":null,"key_verified_at":1,"needs_key_check":false,"key_check_due":false,
                 "key_copy_in_downloads":null}
                """#.utf8))
        }
        let stopped = #"{"started_at":500,"finished_at":510,"ok":false,"message":"stopped","version":null,"stopped":true}"#
        let failed = #"{"started_at":500,"finished_at":510,"ok":false,"message":"offline","version":null}"#
        XCTAssertEqual(try status(stopped, success: "100").handledAt, Date(timeIntervalSince1970: 500))
        XCTAssertEqual(try status(stopped, success: "null").handledAt, Date(timeIntervalSince1970: 500))
        XCTAssertEqual(try status(failed, success: "100").handledAt, Date(timeIntervalSince1970: 100))
        XCTAssertNil(try status(failed, success: "null").handledAt)
    }

    func testProgressLines() throws {
        let p = BackupProgress.parse(#"{"event":"progress","phase":"uploading","bytes_read":50,"total_bytes":200,"bytes_uploaded":10,"bytes_downloaded":0,"files_done":1,"total_files":4}"#)
        XCTAssertEqual(p?.fraction, 0.25)
        XCTAssertEqual(p?.detail.contains("1/4 files"), true)
        XCTAssertNil(BackupProgress.parse(#"{"version":1}"#))
        // As the CLI really prints it: fields sorted by name.
        let q = BackupProgress.parse(#"{"bytes_downloaded":0,"bytes_read":50,"bytes_uploaded":0,"can_pause":true,"event":"progress","files_done":0,"paused":true,"pausing":true,"phase":"uploading","stopping":false,"total_bytes":100,"total_files":1}"#)
        XCTAssertEqual(q?.fraction, 0.5)
        XCTAssertEqual(q?.transferState, .paused)
        let r = CLIResult(status: 0, stdout: Data("""
            {"event":"progress","phase":"x","bytes_read":0,"total_bytes":0,"bytes_uploaded":0,"bytes_downloaded":0,"files_done":0,"total_files":0}
            {"sets":["main"]}

            """.utf8), stderr: "")
        XCTAssertEqual(try r.lastJSON(BackupSets.self).sets, ["main"])
    }
}

final class PassphraseRuleTests: XCTestCase {
    /// The same cases as the Rust rule's test (`locktight_core::passphrase`), so both agree.
    func testRule() {
        XCTAssertEqual(PassphraseRule.problem("Ab!4567"), "Use at least 8 characters.")
        XCTAssertEqual(PassphraseRule.problem("abcdefg!"), "Add a capital letter.")
        XCTAssertEqual(PassphraseRule.problem("Abcdefgh"), "Add a symbol, such as ! ? # or -.")
        XCTAssertEqual(PassphraseRule.problem("Abc defgh"), "Add a symbol, such as ! ? # or -.")
        XCTAssertNil(PassphraseRule.problem("Abcdefg!"))
        XCTAssertNil(PassphraseRule.problem("Correct-Horse"))
        XCTAssertNil(PassphraseRule.problem("Éééééé-é"))
        XCTAssertEqual(PassphraseRule.problem("Éé-é"), "Use at least 8 characters.")
        XCTAssertEqual(PassphraseRule.checks("abc").map(\.met), [false, false, false])
        XCTAssertEqual(PassphraseRule.checks("Abcdefg!").map(\.met), [true, true, true])
    }
}

final class KitFileTests: XCTestCase {
    static let words = (1...24).map { "w\(String(repeating: "a", count: 2))\(Character(UnicodeScalar(96 + ($0 % 26 == 0 ? 26 : $0 % 26))!))" }

    func testReadsTheKitFileLayout() throws {
        // The layout the CLI writes: three columns of "N. word", row by row.
        var text = "LockTight Recovery Kit\nCreated 2026-12-19 · Vault 01234567\n\nThe 24 words:\n"
        for row in 0..<8 {
            text += (0..<3).map { col in
                let i = row + col * 8
                return "  \(String(format: "%2d", i + 1)). \(Self.words[i])"
            }.joined() + "\n"
        }
        text += "\nTo recover on a new Mac:\n  - Install LockTight.\n"
        XCTAssertEqual(try RecoveryKit.wordsFromKitText(text), Self.words)
    }

    func testReadsPlainWords() throws {
        XCTAssertEqual(try RecoveryKit.wordsFromKitText(Self.words.joined(separator: "\n")), Self.words)
    }

    func testRefusesBadFiles() {
        let numbered = Self.words.enumerated().map { "\($0.offset + 1). \($0.element)" }
        XCTAssertThrowsError(try RecoveryKit.wordsFromKitText(numbered.dropLast().joined(separator: " "))) {
            XCTAssertEqual($0 as? KitFileError, .missing(found: 23))
        }
        XCTAssertThrowsError(try RecoveryKit.wordsFromKitText(numbered.joined(separator: " ") + " 3. other")) {
            XCTAssertEqual($0 as? KitFileError, .conflict(3))
        }
        XCTAssertThrowsError(try RecoveryKit.wordsFromKitText("LockTight Backup Key\nabc")) {
            XCTAssertEqual($0 as? KitFileError, .backupKey)
        }
        XCTAssertThrowsError(try RecoveryKit.wordsFromKitText("Hello, nothing to see.")) {
            XCTAssertEqual($0 as? KitFileError, .notFound)
        }
    }

    /// Saving the kit never costs the person the file that was there, and leaves no part of the
    /// words behind when it fails.
    func testSavingTheKit() throws {
        let fm = FileManager.default
        let dir = fm.temporaryDirectory.appending(path: "kit-\(UUID().uuidString)")
        try fm.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: dir) }
        let url = dir.appending(path: "Kit.txt")
        try Data("an older kit".utf8).write(to: url)

        // A folder that takes no new files: the older kit is still there, and nothing else.
        try fm.setAttributes([.posixPermissions: 0o500], ofItemAtPath: dir.path)
        XCTAssertThrowsError(try RecoveryKit.save("words", to: url))
        try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir.path)
        XCTAssertEqual(try String(contentsOf: url, encoding: .utf8), "an older kit")
        XCTAssertEqual(try fm.contentsOfDirectory(atPath: dir.path), ["Kit.txt"])

        // The last step fails, because a folder has that name: the words are gone from the disk.
        let folder = dir.appending(path: "Folder.txt")
        try fm.createDirectory(at: folder, withIntermediateDirectories: true)
        XCTAssertThrowsError(try RecoveryKit.save("words", to: folder))
        XCTAssertEqual(try fm.contentsOfDirectory(atPath: dir.path).sorted(), ["Folder.txt", "Kit.txt"])

        try RecoveryKit.save("words", to: url)
        XCTAssertEqual(try String(contentsOf: url, encoding: .utf8), "words")
        XCTAssertEqual(try fm.attributesOfItem(atPath: url.path)[.posixPermissions] as? Int, 0o600)
        let saved = URL(fileURLWithPath: url.path)
        XCTAssertEqual(try saved.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup, true)
        XCTAssertEqual(try fm.contentsOfDirectory(atPath: dir.path).sorted(), ["Folder.txt", "Kit.txt"])
    }

    func testSyncedFolders() {
        let home = FileManager.default.homeDirectoryForCurrentUser
        XCTAssertEqual(SyncedFolder.service(for: home.appending(path: "Library/Mobile Documents/com~apple~CloudDocs")), "iCloud Drive")
        XCTAssertEqual(SyncedFolder.service(for: home.appending(path: "Library/CloudStorage/GoogleDrive-x/My Drive")), "Google Drive")
        XCTAssertNil(SyncedFolder.service(for: URL(fileURLWithPath: "/Volumes/USB")))
    }
}

final class StorageReplyTests: XCTestCase {
    /// The JSON `locktight --json storage` prints (copied from a run on a local test vault).
    func testDecodesTheCLIReply() throws {
        let json = """
        {"blob_bytes":4194304,"deleted_bytes":0,"deleted_files":0,"file_bytes":3000000,"files":1,
         "last_check":{"at":1797757200,"clean":true,"finished":true,"sample":null},"other_bytes":4194304,
         "parity_bytes":0,"pending_upload_bytes":0,
         "space":{"free":87131111424,"service":"The disk","total":994614288384,"trash":null,"used":907483176960},
         "space_error":null,"vault_bytes":8388608,"warning":null,"wasted_bytes":0}
        """
        let r = try LT.decoder.decode(StorageReply.self, from: Data(json.utf8))
        XCTAssertEqual(r.vaultBytes, 8_388_608)
        XCTAssertEqual(r.space?.service, "The disk")
        XCTAssertNil(r.space?.trash)
        XCTAssertEqual(r.lastCheck?.clean, true)
        XCTAssertNil(r.warning)
        let w = try LT.decoder.decode(SpaceWarning.self, from: Data(#"{"level":"critical","message":"x"}"#.utf8))
        XCTAssertTrue(w.isCritical)
    }
}

/// Uploads that go by changes: a vault that numbers its changes, and a clock that the test turns.
final class ChangeWatchTests: XCTestCase {
    let ten: TimeInterval = 600

    /// A vault in which nothing waits.
    func idle(_ t: TimeInterval = 0) -> ChangeWatch {
        var w = ChangeWatch()
        w.saw(items: 0, bytes: 0, lastChange: 0, at: t)
        return w
    }

    func testAChangeWaitsAndEveryFurtherOneStartsTheWaitAgain() {
        var w = idle()
        XCTAssertNil(w.due(wait: ten))
        XCTAssertFalse(w.isWaiting)
        w.saw(items: 1, bytes: 10, lastChange: 4, at: 100)
        XCTAssertEqual(w.due(wait: ten), 700)
        XCTAssertTrue(w.isWaiting)
        // Polls that say the same change nothing.
        for t in stride(from: 102.0, to: 690, by: 2) { w.saw(items: 1, bytes: 10, lastChange: 4, at: t) }
        XCTAssertEqual(w.due(wait: ten), 700)
        // The same file is saved again, with the same size, just before the end.
        w.saw(items: 1, bytes: 10, lastChange: 5, at: 698)
        XCTAssertEqual(w.due(wait: ten), 1298)
        // Another wait counts from the same change.
        XCTAssertEqual(w.due(wait: 120), 818)
        // Uploaded: nothing waits any more, and the next change begins from its own time.
        w.dealt(with: 5)
        w.saw(items: 0, bytes: 0, lastChange: 0, at: 1400)
        XCTAssertNil(w.due(wait: ten))
        w.saw(items: 1, bytes: 10, lastChange: 6, at: 9000)
        XCTAssertEqual(w.due(wait: ten), 9600)
    }

    func testChangesThatNeverStopGoUpAllTheSame() {
        for wait in ChangeWatch.choices.map({ TimeInterval($0 * 60) }) {
            var w = idle()
            var t = 0.0, n: UInt64 = 0
            // Something is saved every minute, and the upload begins when it is due.
            while t <= 48 * 3600 {
                n += 1
                w.saw(items: 1, bytes: 1, lastChange: n, at: t)
                if w.due(wait: wait)! <= t { break }
                t += 60
            }
            XCTAssertEqual(t, max(3600, 4 * wait), "\(wait)")
            // After it the time begins again.
            w.dealt(with: n)
            w.saw(items: 1, bytes: 1, lastChange: n + 1, at: t + 60)
            XCTAssertEqual(w.due(wait: wait), t + 60 + wait)
        }
    }

    func testChangesFromBeforeTheUnlockHadTheirWait() {
        var w = ChangeWatch()
        XCTAssertNil(w.due(wait: ten), "the vault has not said anything yet")
        w.saw(items: 3, bytes: 10, lastChange: 40, at: 50)
        XCTAssertEqual(w.due(wait: ten), 50, "at once")
        // This Mac is offline, and somebody goes on working in the folder.
        w.saw(items: 3, bytes: 11, lastChange: 41, at: 80)
        XCTAssertEqual(w.due(wait: ten), 680)
        // Tags that were removed before: the vault counts them without knowing when.
        w = ChangeWatch()
        w.saw(items: 1, bytes: 0, lastChange: 0, at: 5)
        XCTAssertEqual(w.due(wait: ten), 5)
        w.dealt(with: 0)
        XCTAssertNil(w.due(wait: ten))
    }

    func testWhatChangesDuringAnUploadGetsAWaitOfItsOwn() {
        var w = idle()
        w.saw(items: 2, bytes: 10, lastChange: 8, at: 0)
        // The upload begins at 600 and looks at 8. Something is saved at 610 and 640.
        w.saw(items: 3, bytes: 20, lastChange: 9, at: 610)
        w.saw(items: 3, bytes: 20, lastChange: 10, at: 640)
        w.dealt(with: 8)
        XCTAssertEqual(w.due(wait: ten), 1240)
        // The rest is there still, when the vault says so again.
        w.saw(items: 1, bytes: 10, lastChange: 10, at: 700)
        XCTAssertEqual(w.due(wait: ten), 1240)
        // An upload can look at a change before the vault has told of it.
        w.dealt(with: 11)
        w.saw(items: 1, bytes: 10, lastChange: 11, at: 702)
        XCTAssertNil(w.due(wait: ten))
        // That one does not count towards the longest wait of the next.
        w.saw(items: 1, bytes: 10, lastChange: 12, at: 90_000)
        XCTAssertEqual(w.due(wait: ten), 90_600)
    }

    func testHeldAndStoppedChangesWaitForAnotherOne() {
        var w = idle()
        w.saw(items: 60, bytes: 10, lastChange: 60, at: 0)
        w.dealt(with: 60) // held for review
        XCTAssertNil(w.due(wait: ten))
        XCTAssertFalse(w.isWaiting)
        w.saw(items: 60, bytes: 10, lastChange: 60, at: 5000)
        XCTAssertNil(w.due(wait: ten))
        w.saw(items: 61, bytes: 10, lastChange: 61, at: 6000)
        XCTAssertEqual(w.due(wait: ten), 6600)
        w.dealt(with: nil) // stopped by the person
        XCTAssertNil(w.due(wait: ten))
        // A change is taken back: the others are no newer for it.
        w.saw(items: 60, bytes: 10, lastChange: 60, at: 7000)
        XCTAssertNil(w.due(wait: ten))
        w.saw(items: 61, bytes: 10, lastChange: 62, at: 8000)
        XCTAssertEqual(w.due(wait: ten), 8600)
    }

    func testAFailureAndFilesThatAreBeingSaved() {
        var w = idle()
        w.saw(items: 1, bytes: 10, lastChange: 1, at: 0)
        w.failed(at: 600)
        XCTAssertEqual(w.due(wait: ten), 1500)
        XCTAssertTrue(w.triesAgain)
        // New changes do not try it sooner, and do not put it off.
        w.saw(items: 1, bytes: 10, lastChange: 2, at: 610)
        w.saw(items: 1, bytes: 10, lastChange: 3, at: 1400)
        XCTAssertEqual(w.due(wait: ten), 1500)
        w.mended()
        XCTAssertFalse(w.triesAgain)
        XCTAssertEqual(w.due(wait: ten), 2000)
        // A file was left out because an app has it open.
        w.dealt(with: 3)
        w.lookAgain(at: 2000, wait: ten)
        XCTAssertTrue(w.triesAgain)
        XCTAssertEqual(w.due(wait: ten), 2600)
        var long = w
        long.lookAgain(at: 2000, wait: 7200)
        XCTAssertEqual(long.due(wait: 7200), 2900, "after 15 minutes at the latest")
        // Something else changes meanwhile: that has its own wait, and the file goes with it.
        w.saw(items: 2, bytes: 10, lastChange: 4, at: 2500)
        XCTAssertEqual(w.due(wait: ten), 3100)
        XCTAssertFalse(w.triesAgain)
        // All of it was uploaded by hand.
        w.saw(items: 0, bytes: 0, lastChange: 0, at: 2600)
        XCTAssertNil(w.due(wait: ten))
        XCTAssertFalse(w.triesAgain)
    }

    func testAnotherSettingStartsTheWaitAgain() {
        var w = idle()
        w.restart(at: 5)
        XCTAssertNil(w.due(wait: ten))
        w.saw(items: 1, bytes: 10, lastChange: 1, at: 10)
        w.dealt(with: 1)
        w.restart(at: 5000)
        XCTAssertEqual(w.due(wait: ten), 5600, "what was held or stopped counts again")
        w = ChangeWatch()
        w.saw(items: 1, bytes: 10, lastChange: 1, at: 10)
        w.restart(at: 20)
        XCTAssertEqual(w.due(wait: ten), 620, "and what was due at once waits")
    }

    /// A vault that an older version opened in Terminal does not say the number.
    func testWithoutNumbersOtherCountsAreChanges() {
        var w = ChangeWatch()
        w.saw(items: 0, bytes: 0, lastChange: nil, at: 0)
        XCTAssertNil(w.due(wait: ten))
        w.saw(items: 1, bytes: 10, lastChange: nil, at: 100)
        w.saw(items: 1, bytes: 10, lastChange: nil, at: 200)
        XCTAssertEqual(w.due(wait: ten), 700)
        w.saw(items: 1, bytes: 12, lastChange: nil, at: 300)
        XCTAssertEqual(w.due(wait: ten), 900)
        w.dealt(with: nil)
        XCTAssertNil(w.due(wait: ten))
        w.saw(items: 0, bytes: 0, lastChange: nil, at: 1000)
        w.saw(items: 1, bytes: 12, lastChange: nil, at: 2000)
        XCTAssertEqual(w.due(wait: ten), 2600)
    }

    /// The vault's replies as it sends them.
    func testNumbersInReplies() throws {
        let j = try LT.decoder.decode(JobResult.self, from: Data(
            #"{"kind":"commit","ok":true,"message":"","finished":5,"data":{"last_change":17,"being_saved":1}}"#.utf8))
        XCTAssertEqual(j.lastChange, 17)
        let old = try LT.decoder.decode(JobResult.self, from: Data(
            #"{"kind":"commit","ok":true,"message":"","finished":5,"data":{"being_saved":1}}"#.utf8))
        XCTAssertNil(old.lastChange)
    }
}

final class AutoUploadScheduleTests: XCTestCase {
    var cal: Calendar = {
        var c = Calendar(identifier: .gregorian)
        c.timeZone = TimeZone(identifier: "America/New_York")!
        return c
    }()

    func date(_ s: String) -> Date {
        let f = DateFormatter()
        f.calendar = cal
        f.timeZone = cal.timeZone
        f.dateFormat = "yyyy-MM-dd HH:mm"
        return f.date(from: s)!
    }

    func sched(_ every: Int, _ unit: AutoUploadSchedule.Unit, _ h: Int, _ m: Int = 0,
               anchor: String = "2026-12-01 09:00") -> AutoUploadSchedule
    {
        AutoUploadSchedule(every: every, unit: unit, hour: h, minute: m, anchorDay: date(anchor))
    }

    func testDailyDefault() {
        let s = AutoUploadSchedule(anchorDay: date("2026-12-01 09:00"))
        XCTAssertEqual(s.every, 1)
        XCTAssertEqual(s.unit, .days)
        XCTAssertEqual(s.hour, 12)
        XCTAssertEqual(s.lastSlot(atOrBefore: date("2026-12-19 11:59"), calendar: cal), date("2026-12-18 12:00"))
        XCTAssertEqual(s.lastSlot(atOrBefore: date("2026-12-19 12:00"), calendar: cal), date("2026-12-19 12:00"))
        XCTAssertEqual(s.nextSlot(after: date("2026-12-19 12:00"), calendar: cal), date("2026-12-20 12:00"))
    }

    func testEveryHoursFromAStartTime() {
        // 12 PM, then every 6 hours: 12 AM, 6 AM, 12 PM, 6 PM each day.
        let s = sched(6, .hours, 12)
        let day = s.times(on: date("2026-12-19 15:00"), calendar: cal)
        XCTAssertEqual(day, ["00:00", "06:00", "12:00", "18:00"].map { date("2026-12-19 \($0)") })
        XCTAssertEqual(s.nextSlot(after: date("2026-12-19 18:00"), calendar: cal), date("2026-12-20 00:00"))
        XCTAssertEqual(s.lastSlot(atOrBefore: date("2026-12-19 05:59"), calendar: cal), date("2026-12-19 00:00"))
        // A start time off the hour keeps its minutes.
        let t = sched(8, .hours, 9, 30)
        XCTAssertEqual(t.times(on: date("2026-12-19 15:00"), calendar: cal),
                       ["01:30", "09:30", "17:30"].map { date("2026-12-19 \($0)") })
    }

    func testEveryMinutes() {
        let s = sched(15, .minutes, 12, 5)
        let day = s.times(on: date("2026-12-19 15:00"), calendar: cal)
        XCTAssertEqual(day.count, 96)
        XCTAssertEqual(day.first, date("2026-12-19 00:05"))
        XCTAssertEqual(s.nextSlot(after: date("2026-12-19 15:06"), calendar: cal), date("2026-12-19 15:20"))
    }

    func testEveryFewDaysCountsFromTheAnchorDay() {
        let s = sched(3, .days, 12, anchor: "2026-12-01 20:00")
        XCTAssertEqual(s.times(on: date("2026-12-02 08:00"), calendar: cal), [])
        XCTAssertEqual(s.times(on: date("2026-12-04 08:00"), calendar: cal), [date("2026-12-04 12:00")])
        XCTAssertEqual(s.nextSlot(after: date("2026-12-04 12:00"), calendar: cal), date("2026-12-07 12:00"))
        XCTAssertEqual(s.lastSlot(atOrBefore: date("2026-12-06 23:00"), calendar: cal), date("2026-12-04 12:00"))
        // Weekly.
        let w = sched(7, .days, 12, anchor: "2026-12-01 20:00")
        XCTAssertEqual(w.nextSlot(after: date("2026-12-02 08:00"), calendar: cal), date("2026-12-08 12:00"))
    }

    func testStaysOnTheClockAcrossDaylightSaving() {
        // US clocks go back on 2026-11-01 and forward on 2027-03-14.
        let s = sched(12, .hours, 12)
        XCTAssertEqual(s.times(on: date("2026-11-01 15:00"), calendar: cal),
                       [date("2026-11-01 00:00"), date("2026-11-01 12:00")])
        let d = sched(1, .days, 12)
        XCTAssertEqual(d.nextSlot(after: date("2027-03-13 13:00"), calendar: cal), date("2027-03-14 12:00"))
        // 2:30 AM doesn't exist on 2027-03-14: it moves later, once.
        let gap = sched(1, .days, 2, 30)
        let t = gap.times(on: date("2027-03-14 12:00"), calendar: cal)
        XCTAssertEqual(t.count, 1)
        XCTAssertEqual(cal.component(.hour, from: t[0]), 3)
    }

    func testDueOnlyAfterAPassedTimeAndNotRightAfterChangingIt() {
        let s = sched(1, .days, 12)
        let changed = date("2026-12-19 13:00")
        // Changed after today's 12 PM: the first upload is tomorrow at 12 PM.
        XCTAssertFalse(s.isDue(handledThrough: nil, configuredAt: changed, lastAttempt: nil,
                               now: date("2026-12-19 18:00"), calendar: cal))
        XCTAssertTrue(s.isDue(handledThrough: nil, configuredAt: changed, lastAttempt: nil,
                              now: date("2026-12-20 12:00"), calendar: cal))
        // Handled at 12:00: not due again until the next day.
        XCTAssertFalse(s.isDue(handledThrough: date("2026-12-20 12:00"), configuredAt: changed, lastAttempt: nil,
                               now: date("2026-12-20 23:00"), calendar: cal))
        // Missed while asleep or locked: due at the next chance, still the same slot.
        XCTAssertTrue(s.isDue(handledThrough: date("2026-12-20 12:00"), configuredAt: changed, lastAttempt: nil,
                              now: date("2026-12-22 08:00"), calendar: cal))
        // After a failed try: waits 15 minutes.
        XCTAssertFalse(s.isDue(handledThrough: date("2026-12-20 12:00"), configuredAt: changed,
                               lastAttempt: date("2026-12-21 12:00"), now: date("2026-12-21 12:10"), calendar: cal))
        XCTAssertTrue(s.isDue(handledThrough: date("2026-12-20 12:00"), configuredAt: changed,
                              lastAttempt: date("2026-12-21 12:00"), now: date("2026-12-21 12:16"), calendar: cal))
        // This Mac's clock was years ahead for a moment, and something was uploaded or set then.
        let wrong = date("2031-01-01 12:00")
        XCTAssertTrue(s.isDue(handledThrough: wrong, configuredAt: changed, lastAttempt: wrong,
                              now: date("2026-12-21 12:00"), calendar: cal))
        XCTAssertTrue(s.isDue(handledThrough: nil, configuredAt: wrong, lastAttempt: nil,
                              now: date("2026-12-21 12:00"), calendar: cal))
        // Off: never due.
        var off = s
        off.enabled = false
        XCTAssertFalse(off.isDue(handledThrough: nil, configuredAt: changed, lastAttempt: nil,
                                 now: date("2026-12-25 12:00"), calendar: cal))
    }

    func testChoicesDivideADay() {
        for c in AutoUploadSchedule.choices where c.unit != .days {
            let minutes = c.unit == .minutes ? c.every : c.every * 60
            XCTAssertEqual(1440 % minutes, 0, c.label)
        }
        XCTAssertTrue(AutoUploadSchedule.choices.contains(AutoUploadSchedule.Choice(every: 1, unit: .days)))
    }

    func testWording() {
        let en = Locale(identifier: "en_US")
        // macOS puts a narrow no-break space before AM/PM.
        func plain(_ t: String) -> String { t.replacingOccurrences(of: "\u{202F}", with: " ") }
        XCTAssertEqual(plain(sched(1, .days, 12).summary(calendar: cal, locale: en)), "every day at 12:00 PM")
        XCTAssertEqual(plain(sched(6, .hours, 12).summary(calendar: cal, locale: en)), "every 6 hours from 12:00 PM")
        XCTAssertEqual(plain(sched(30, .minutes, 12).summary(calendar: cal, locale: en)), "every 30 minutes")
        XCTAssertEqual(plain(sched(7, .days, 9).summary(calendar: cal, locale: en)), "every week at 9:00 AM")
        let now = date("2026-12-19 10:00")
        XCTAssertEqual(plain(AutoUploadSchedule.whenText(date("2026-12-19 12:00"), now: now, calendar: cal, locale: en)),
                       "today at 12:00 PM")
        XCTAssertEqual(plain(AutoUploadSchedule.whenText(date("2026-12-20 06:00"), now: now, calendar: cal, locale: en)),
                       "tomorrow at 6:00 AM")
    }

    func testPolicy() {
        let wifi = NetworkState()
        let hotspot = NetworkState(expensive: true)
        XCTAssertEqual(AutoUploadPolicy.decide(unlocked: true, staged: 3, jobRunning: false, network: wifi,
                                               allowMetered: false), .run)
        XCTAssertEqual(AutoUploadPolicy.decide(unlocked: true, staged: 0, jobRunning: false, network: wifi,
                                               allowMetered: false), .nothingToDo)
        if case .wait = AutoUploadPolicy.decide(unlocked: false, staged: 3, jobRunning: false, network: wifi,
                                                allowMetered: false) {} else { XCTFail("locked should wait") }
        if case .wait = AutoUploadPolicy.decide(unlocked: true, staged: 3, jobRunning: true, network: wifi,
                                                allowMetered: false) {} else { XCTFail("busy should wait") }
        if case .wait = AutoUploadPolicy.decide(unlocked: true, staged: 3, jobRunning: false, network: hotspot,
                                                allowMetered: false) {} else { XCTFail("hotspot should wait") }
        XCTAssertEqual(AutoUploadPolicy.decide(unlocked: true, staged: 3, jobRunning: false, network: hotspot,
                                               allowMetered: true), .run)
        // An unfinished upload, or a Mac that can only read, holds the scheduled upload.
        if case .wait(let why) = AutoUploadPolicy.decide(unlocked: true, staged: 3, jobRunning: false, network: wifi,
                                                         allowMetered: false, pendingResume: true) {
            XCTAssertTrue(why.contains("Resume Upload"), why)
        } else { XCTFail("pending work should wait") }
        if case .wait = AutoUploadPolicy.decide(unlocked: true, staged: 3, jobRunning: false, network: wifi,
                                                allowMetered: false, readOnly: true) {} else { XCTFail("read-only should wait") }
        XCTAssertEqual(AutoUploadPolicy.decide(unlocked: true, staged: 0, jobRunning: false, network: wifi,
                                               allowMetered: false, pendingResume: true), .nothingToDo)
    }

    func testABreakInAutomaticUploads() {
        var cal = Calendar(identifier: .gregorian)
        cal.timeZone = TimeZone(identifier: "America/New_York")!
        let us = Locale(identifier: "en_US")
        let now = cal.date(from: DateComponents(year: 2026, month: 12, day: 21, hour: 23, minute: 50))!
        XCTAssertEqual(AutoUploadPause.hour.end(from: now, calendar: cal).timeIntervalSince(now), 3600)
        let morning = AutoUploadPause.tomorrow.end(from: now, calendar: cal)
        XCTAssertEqual(cal.dateComponents([.day, .hour, .minute], from: morning),
                       DateComponents(day: 22, hour: 6, minute: 0))
        let text = AutoUploadPause.untilText(morning, now: now, calendar: cal, locale: us)
            .replacingOccurrences(of: "\u{202F}", with: " ")
        XCTAssertEqual(text, "until tomorrow at 6:00 AM")
        // "Until I resume" survives being kept as a number in the preferences.
        let kept = Date(timeIntervalSince1970: AutoUploadPause.untilResumed.end(from: now).timeIntervalSince1970)
        XCTAssertEqual(AutoUploadPause.untilText(kept, now: now), "until you resume them")
        for p in AutoUploadPause.allCases {
            XCTAssertFalse(AutoUploadPause.isOver(p.end(from: now, calendar: cal), now: now))
        }
        XCTAssertFalse(AutoUploadPause.isOver(kept, now: now))
        XCTAssertTrue(AutoUploadPause.isOver(now, now: now))
        // It began while this Mac's clock was years ahead.
        XCTAssertTrue(AutoUploadPause.isOver(now.addingTimeInterval(1e8), now: now))
        XCTAssertGreaterThan(kept, now)
    }

    func testHelperEnvironmentAndTrust() throws {
        let env = CLI.childEnvironment(["HOME": "/Users/x", "TMPDIR": "/tmp/x/", "PATH": "/evil/bin",
                                        "DYLD_INSERT_LIBRARIES": "/evil.dylib",
                                        "LOCKTIGHT_DRIVE_API_BASE": "http://127.0.0.1:1",
                                        "LOCKTIGHT_HOME": "/tmp/x/home"])
        XCTAssertEqual(env["LOCKTIGHT_HOME"], "/tmp/x/home", "the data folder passes in every build")
        XCTAssertEqual(env["PATH"], "/usr/bin:/bin:/usr/sbin:/sbin")
        XCTAssertEqual(env["HOME"], "/Users/x")
        XCTAssertNil(env["DYLD_INSERT_LIBRARIES"])
        #if DEBUG
        XCTAssertEqual(env["LOCKTIGHT_DRIVE_API_BASE"], "http://127.0.0.1:1", "test overrides pass only in development builds")
        #else
        XCTAssertNil(env["LOCKTIGHT_DRIVE_API_BASE"])
        #endif

        // A helper that is a link, or in an unsigned bundle, is not trusted.
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("lt-trust-\(UUID().uuidString)")
        let bundle = dir.appendingPathComponent("Fake.app")
        let helpers = bundle.appendingPathComponent("Contents/Helpers")
        try FileManager.default.createDirectory(at: helpers, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let elsewhere = dir.appendingPathComponent("other-tool")
        try Data("#!/bin/sh\n".utf8).write(to: elsewhere)
        try FileManager.default.createSymbolicLink(at: helpers.appendingPathComponent("locktight"),
                                                   withDestinationURL: elsewhere)
        XCTAssertFalse(CLI.trustedHelper(helpers.appendingPathComponent("locktight"), in: bundle))
        try FileManager.default.removeItem(at: helpers.appendingPathComponent("locktight"))
        try Data("#!/bin/sh\n".utf8).write(to: helpers.appendingPathComponent("locktight"))
        XCTAssertFalse(CLI.trustedHelper(helpers.appendingPathComponent("locktight"), in: bundle))
    }

    func testALinkInTheChosenFolderIsNamed() throws {
        let fm = FileManager.default
        let made = fm.temporaryDirectory.appendingPathComponent("lt-link-\(UUID().uuidString)")
        try fm.createDirectory(at: made.appendingPathComponent("real"), withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: made) }
        let p = try XCTUnwrap(realpath(made.path, nil))
        let root = String(cString: p)
        free(p)
        func seen(_ path: String) -> String? { RealLocation.behindLink(URL(fileURLWithPath: root + path)) }
        try fm.createSymbolicLink(atPath: root + "/link", withDestinationPath: root + "/real")
        try fm.createSymbolicLink(atPath: root + "/dead", withDestinationPath: root + "/gone")
        XCTAssertNil(seen("/real"))
        XCTAssertNil(seen("/real/new/deeper"))
        XCTAssertEqual(seen("/link"), root + "/real")
        XCTAssertEqual(seen("/link/new/deeper"), root + "/real/new/deeper")
        XCTAssertEqual(seen("/dead"), root + "/gone")
    }

    func testReviewThreshold() {
        func changes(_ n: Int) -> ChangeSet {
            ChangeSet(deleted: (0..<n).map { FileChange(path: "/f\($0)", size: 1, sha512: "x") })
        }
        XCTAssertFalse(AutoUploadPolicy.needsReview(changes(50), askAbove: 50))
        XCTAssertTrue(AutoUploadPolicy.needsReview(changes(51), askAbove: 50))
        XCTAssertFalse(AutoUploadPolicy.needsReview(changes(500), askAbove: nil))
    }

    /// What cannot be repaired: a blob by the beginning of its name, anything else by what it is.
    func testUnrepairableLine() {
        let blob = "4004d8a8-3a27-e8f5-ccfa-d8c67b675af1"
        func line(_ object: String, _ files: [String]) -> String {
            Unrepairable(object: object, reason: "too much is lost", files: files).line
        }
        XCTAssertEqual(line(blob, ["/a", "/b"]), "Can't repair 4004d8a8-3a2…: too much is lost (2 files)")
        XCTAssertEqual(line(blob, ["/a"]), "Can't repair 4004d8a8-3a2…: too much is lost (1 file)")
        XCTAssertEqual(line("catalog snapshot v63", []), "Can't repair catalog snapshot v63: too much is lost")
    }
}
