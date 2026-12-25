@testable import LockTightKit
import XCTest

/// What the app concludes from the replies about a backup's place, its versions and a delete.
final class BackupUnitTests: XCTestCase {
    func status(_ target: String, _ more: String = "") throws -> BackupStatus {
        try LT.decoder.decode(BackupStatus.self, from: Data(#"""
            {"set":"main","backup_id":"X","target":"\#(target)","folders":[],"excludes":[],"schedule":"daily",
             "versions":[],"blobs":0,"stored_bytes":0,"needs_key_check":false,"key_check_due":false\#(more)}
            """#.utf8))
    }

    func testABackupThatCannotRunWhereItIsWaits() throws {
        // An older locktight does not say.
        let fine = try status("local:/Volumes/Disk")
        XCTAssertNil(fine.placeProblem)
        XCTAssertNil(fine.cannotRunReason)
        XCTAssertFalse(fine.isHalfDeleted)
        for (word, problem) in [("relative", BackupStatus.PlaceProblem.uncertain), ("missing", .missing), ("empty", .empty)] {
            let s = try status("local:/Volumes/Disk", #","target_problem":"\#(word)","delete_pending":false"#)
            XCTAssertEqual(s.placeProblem, problem)
            XCTAssertNotNil(s.cannotRunReason)
        }
        // Google Drive is asked again: another sign-in may bring the files back.
        let drive = try status("drive", #","target_problem":"empty","delete_pending":false"#)
        XCTAssertEqual(drive.placeProblem, .empty)
        XCTAssertNil(drive.cannotRunReason)
        let half = try status("drive", #","target_problem":null,"delete_pending":true"#)
        XCTAssertTrue(half.isHalfDeleted)
        XCTAssertEqual(half.cannotRunReason, "deleting this backup is not finished")
    }

    func testWhatCouldNotBeReadAndWhatIsStillKept() throws {
        let fm = FileManager.default
        let dir = fm.temporaryDirectory.appendingPathComponent("unread-\(UUID().uuidString)")
        defer { try? fm.removeItem(at: dir) }
        func s(_ why: String) throws -> BackupStatus {
            try status("drive", #","unread":[{"path":"P","place":"\#(dir.path)","why":"\#(why)","copy_from":86400}],"# + #"""
                "old_backups":[{"backup_id":"OLD","versions":[[2,86400],[1,0]],"only_there":7,
                "examples":["/a","/b","/c","/d","/e"],"why":"the new one has not read everything"}]
                """#)
        }
        let gone = "it is not there", empty = "it is empty, and it had files at the last backup"
        XCTAssertFalse(try s(gone).readableAgain())
        try fm.createDirectory(at: dir, withIntermediateDirectories: true)
        XCTAssertTrue(try s(gone).readableAgain())
        try Data().write(to: dir.appendingPathComponent(".DS_Store"))
        XCTAssertFalse(try s(empty).readableAgain())
        try Data().write(to: dir.appendingPathComponent("photo"))
        XCTAssertTrue(try s(empty).readableAgain())
        XCTAssertFalse(try s("Permission denied").readableAgain(), "macOS decides that, and not we")
        XCTAssertFalse(try status("drive").readableAgain(), "an older locktight does not say")
        let st = try s(gone)
        XCTAssertTrue(st.unread![0].text.contains("is kept"))
        XCTAssertEqual(st.oldBackups![0].versions, [[2, 86400], [1, 0]])
        XCTAssertEqual(st.oldBackups![0].loss, "7 files are only in it: /a, /b, /c, /d, /e, and 2 more.")
    }

    func testGivingUpAnOldBackupSaysAllThatIsLost() throws {
        func loss(_ fields: String) throws -> String {
            try status("drive", #","old_backups":[{"backup_id":"OLD","versions":[],"why":"","# + fields + "}]").oldBackups![0].loss
        }
        XCTAssertEqual(try loss(#""only_there":0,"deleted":0,"examples":[],"pinned":null"#), "The new backup has every file of it.")
        XCTAssertEqual(try loss(#""only_there":1,"deleted":1,"examples":["/a"],"pinned":3"#),
                       "1 file is only in it: /a. It was deleted on this Mac. It also has version 3, which you chose to keep.")
        XCTAssertEqual(try loss(#""only_there":3,"deleted":1,"examples":["/a","/b","/c"]"#),
                       "3 files are only in it: /a, /b, /c. 1 of them was deleted on this Mac.")
        XCTAssertEqual(try loss(#""only_there":2,"deleted":2,"examples":["/a","/b"]"#),
                       "2 files are only in it: /a, /b. All of them were deleted on this Mac.")
        XCTAssertTrue(try loss(#""only_there":null,"examples":[],"pinned":2"#).hasSuffix("version 2, which you chose to keep."))
    }

    func testNothingIsReplacedBeforeThePersonSawWhichVersion() {
        func list(missing: UInt64? = nil, last: UInt64? = nil) -> BackupVersionsReply {
            var v = versions([(3, true), (2, true)])
            v = BackupVersionsReply(backupId: "X", versions: v.versions, missingNewest: missing, lastMade: last, looseData: nil)
            return v
        }
        XCTAssertTrue(list(last: 3).beforeReplacing(with: 3).contains("It is the last backup of this Mac"))
        XCTAssertTrue(list().beforeReplacing(with: 3).contains("Nothing on this Mac proves"))
        XCTAssertTrue(list(last: 3).beforeReplacing(with: 2).contains("newer work in these files is lost"))
        let lost = list(missing: 4, last: 4)
        XCTAssertNil(lost.preselected)
        XCTAssertTrue(lost.warning(for: nil)!.hasPrefix("Version 4, the last backup that this Mac made there, is not in the list."))
        XCTAssertTrue(lost.beforeReplacing(with: 3).contains("newer work in these files is lost"))
    }

    func versions(_ all: [(UInt64, Bool)]) -> BackupVersionsReply {
        BackupVersionsReply(backupId: "X", versions: all.map {
            BackupVersionInfo(version: $0.0, createdAt: $0.1 ? 1 : nil, files: 1, bytes: 1, roots: [],
                              problem: $0.1 ? nil : "damaged")
        }, missingNewest: nil, lastMade: nil, looseData: nil)
    }

    func testARestoreNeverStartsWithAnOlderVersionByItself() {
        let good = versions([(3, true), (2, true)])
        XCTAssertEqual(good.preselected, 3)
        XCTAssertNil(good.warning(for: 3))
        XCTAssertNil(good.warning(for: 2), "an older one was chosen on purpose, and the newest opens")

        let bad = versions([(4, false), (3, false), (2, true), (1, false)])
        XCTAssertNil(bad.preselected)
        XCTAssertEqual(bad.warning(for: nil), "Versions 4, 3 are newer, but they can't be opened. "
            + "To restore older files instead, choose a version below.")
        XCTAssertEqual(bad.warning(for: 2), "Versions 4, 3 are newer, but they can't be opened. "
            + "A restore from version 2 brings back older files.")
        // One that is older than the newest does not matter.
        XCTAssertEqual(versions([(3, true), (2, false)]).preselected, 3)
        XCTAssertNil(versions([(3, true), (2, false)]).warning(for: 3))

        XCTAssertNil(versions([]).preselected)
        XCTAssertNil(versions([]).warning(for: nil))
        XCTAssertEqual(versions([(1, false)]).warning(for: nil), "No version of this backup can be opened.")
    }

    func testRepliesOfOlderVersionsAreRead() throws {
        let old = try LT.decoder.decode(BackupDeleteReply.self, from: Data(#"{"files":3,"bytes":9,"failed":0}"#.utf8))
        XCTAssertEqual(old.filesOfEarlierKeys, 0)
        let new = try LT.decoder.decode(BackupDeleteReply.self, from: Data(#"""
            {"files":6,"bytes":9,"failed":0,"notes":[],"generations":[
             {"backup_id":"B","current":true,"files":1,"bytes":4,"versions":[]},
             {"backup_id":"A","current":false,"files":3,"bytes":4,"versions":[2,1]},
             {"backup_id":null,"current":false,"files":2,"bytes":1,"versions":[]}]}
            """#.utf8))
        XCTAssertEqual(new.filesOfEarlierKeys, 5)
        let moved = try LT.decoder.decode(BackupTargetReply.self, from: Data(
            #"{"set":"main","target":"local:/x","started_again":false,"versions":[2,1],"versions_missing":[3]}"#.utf8))
        XCTAssertEqual(moved.versionsMissing, [3])
    }
}
