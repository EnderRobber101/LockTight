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

    func versions(_ all: [(UInt64, Bool)]) -> BackupVersionsReply {
        BackupVersionsReply(backupId: "X", versions: all.map {
            BackupVersionInfo(version: $0.0, createdAt: $0.1 ? 1 : nil, files: 1, bytes: 1, roots: [],
                              problem: $0.1 ? nil : "damaged")
        })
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
