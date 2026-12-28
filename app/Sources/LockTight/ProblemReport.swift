import AppKit
import LockTightKit
import SwiftUI

/// The version, as the app's bundle says it.
enum AppVersion {
    static func info(_ key: String) -> String? { Bundle.main.infoDictionary?[key] as? String }

    static var short: String { "\(info("CFBundleShortVersionString") ?? "") (build \(info("CFBundleVersion") ?? "?"))" }

    static var full: String { "LockTight \(short), commit \(info("LTSourceCommit") ?? "unknown")" }
}

extension AppModel {
    var problemLog: ProblemLog { ProblemLog(folder: appFolder.deletingLastPathComponent()) }

    /// What is known here that can help to find the cause of a problem: numbers and fixed words.
    func problemReport() -> ProblemReport {
        func yes(_ b: Bool?) -> String? { b.map { $0 ? "yes" : "no" } }
        func when(_ d: Date?) -> String { d?.ISO8601Format() ?? "never" }
        func unix(_ t: Int64?) -> Date? { t.map { Date(timeIntervalSince1970: TimeInterval($0)) } }
        var r = ProblemReport()
        let mac = ProcessInfo.processInfo
        var name = [CChar](repeating: 0, count: 64)
        var size = name.count
        sysctlbyname("hw.model", &name, &size, nil, 0)
        r.add("Version", AppVersion.full)
        r.add("Mac", "\(String(cString: name)), macOS \(mac.operatingSystemVersionString), \(Fmt.bytes(mac.physicalMemory)) of memory")
        let home = appFolder.deletingLastPathComponent()
        let disk = try? home.resourceValues(forKeys: [.volumeAvailableCapacityKey, .volumeTotalCapacityKey])
        if let free = disk?.volumeAvailableCapacity, let all = disk?.volumeTotalCapacity {
            r.add("This Mac's disk", "\(Fmt.bytes(UInt64(max(free, 0)))) of \(Fmt.bytes(UInt64(max(all, 0)))) free")
        }
        let drive = vaults.filter { $0.backend == "drive" }.count
        r.add("Vaults on this Mac", "\(drive) on Google Drive, \(vaults.count - drive) in folders")
        r.add("State", "\(phase)")
        if let st = status {
            r.add("Vault version", "\(st.vaultVersion)")
            r.add("Finder changes", "\(st.stagedItems) waiting (\(Fmt.bytes(st.stagedBytes))), \(st.incompleteItems ?? 0) held back")
            r.add("This Mac may upload", yes(st.thisMacWrites))
            r.add("Recovery kit", st.kit?.rawValue)
            r.add("Interrupted work", st.pending.map { "upload \($0.publishVersion != nil), clean-up \($0.cleanupObjects), repair \($0.repairInterrupted)" })
            r.add("Kept offline", "\(Fmt.bytes(st.ssd.pinnedBytes)), \(Fmt.bytes(st.inUse?.offlineLeft ?? 0)) to come, problem \(st.offlineProblem != nil)")
            r.add("Cache", "\(Fmt.bytes(st.ssd.bytes)) of \(Fmt.bytes(st.ssd.cap)) on the disk, \(Fmt.bytes(st.ram.bytes)) in memory")
            r.add("Since unlocking", "\(Fmt.bytes(st.transfer.bytesDownloaded)) downloaded in \(st.transfer.requests) requests")
            r.add("Running", st.job?.kind)
            r.add("Last job", st.lastJob.map { "\($0.kind), \($0.ok ? "finished" : $0.stopped == true ? "stopped" : "failed")" })
        }
        r.add("Google sign-in", usesDrive ? (googleSignedOut ? "ended" : "in use") : "not used")
        r.add("Internet mode", settings.internetMode.rawValue)
        r.add("Automatic lock", "\(AutoLockPolicy.label(settings.autoLockMinutes)); asleep: \(settings.onSleep.rawValue)")
        r.add("Automatic uploads", settings.autoUploadEnabled
            ? "every \(settings.autoUploadChoice.label); paused \(autoUploadsPaused); waiting \(autoUploadWaiting != nil); last finished \(when(settings.lastAutoUpload)); last try \(when(settings.lastAutoTry)), problem \(settings.lastAutoProblem != nil)"
            : "off")
        r.add("Backup", backups.status.map {
            "\($0.isDriveTarget ? "Google Drive" : "folder"), \($0.schedule), \($0.versions.count) versions, last made \(when(unix($0.lastSuccessAt))), "
                + "\($0.unread?.count ?? 0) not readable, problem \($0.targetProblem != nil)"
        } ?? "none")
        r.add("Opens at login", "\(login.state)")
        let crashes = crashReports(in: FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Logs/DiagnosticReports"))
        r.add("Crash reports", crashes.count == 0 ? "none" : "\(crashes.count) in ~/Library/Logs/DiagnosticReports, newest \(when(crashes.newest))")
        r.problems = problemLog.lines()
        return r
    }
}

/// Settings → General: saves the report.
struct ProblemReportRow: View {
    @Environment(AppModel.self) private var model
    @State private var result: String?

    var body: some View {
        LabeledContent("If something goes wrong") {
            HStack(spacing: 8) {
                if let result { Text(result).font(.caption).foregroundStyle(.secondary) }
                Button("Save Problem Report…", action: save)
            }
        }
        Text("A text file for whoever looks for the cause: versions, settings, and when and where in its code LockTight had a problem. It has no names of files, vaults or accounts.")
            .font(.caption).foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
    }

    private func save() {
        let p = NSSavePanel()
        p.nameFieldStringValue = "LockTight Problem Report.txt"
        p.allowedContentTypes = [.plainText]
        guard p.runModal() == .OK, let url = p.url else { return }
        do {
            try Data(model.problemReport().text().utf8).write(to: url)
            result = "Saved"
        } catch {
            result = "Not saved: \(error.localizedDescription)"
        }
    }
}
