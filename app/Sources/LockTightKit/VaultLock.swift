import Foundation

/// The process that holds an open vault's keys. It is known by its number and its start time,
/// because macOS gives the number of a process that ended to a new one.
public struct VaultProcess: Equatable, Sendable {
    public let pid: Int32
    private let startedAt: Int
    private let microseconds: Int32

    /// Nil when no such process runs.
    public init?(pid: Int32) {
        var name: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
        var info = kinfo_proc()
        var size = MemoryLayout<kinfo_proc>.stride
        // One that ended and waits for its parent (a zombie) has no memory left.
        guard pid > 0, sysctl(&name, 4, &info, &size, nil, 0) == 0, size > 0,
              info.kp_proc.p_pid == pid, Int32(info.kp_proc.p_stat) != SZOMB
        else { return nil }
        self.pid = pid
        startedAt = info.kp_proc.p_un.__p_starttime.tv_sec
        microseconds = info.kp_proc.p_un.__p_starttime.tv_usec
    }

    public var isRunning: Bool { VaultProcess(pid: pid) == self }

    /// Blocks until the process has ended, at most `limit` seconds. False if it still runs.
    public func waitForEnd(_ limit: TimeInterval) -> Bool {
        let until = Date().addingTimeInterval(limit)
        while isRunning {
            if Date() >= until { return false }
            usleep(50_000)
        }
        return true
    }
}

/// Locking for the moment before the Mac sleeps. macOS waits with sleeping while this blocks.
public enum VaultLock {
    /// Ask the process to lock, whatever it is doing, and wait until it has ended. Only then are the
    /// vault's keys out of memory: an answer from it is not enough. False if it still runs.
    public static func atOnce(socketPath: String?, process: VaultProcess, within limit: TimeInterval) -> Bool {
        let asked = socketPath.flatMap { ControlClient(socketPath: $0).ask(.unmount(now: true)) }
        return withExtendedLifetime(asked) { process.waitForEnd(limit) }
    }
}
