import Foundation

/// One request to the mount's control socket: `{"cmd": "...", ...}`. Only the fields a
/// command uses are set; nil fields are left out of the JSON.
public struct ControlRequest: Encodable, Equatable, Sendable {
    public var cmd: String
    public var token: UInt64?
    public var background: Bool?
    public var paths: [String]?
    public var dest: String?
    public var sample: Double?
    public var maxRate: UInt64?
    public var restart: Bool?
    public var path: String?
    public var mode: String?
    public var on: Bool?
    public var ssdCap: UInt64?
    public var ramCap: UInt64?
    public var clear: Bool?
    public var olderThanDays: UInt64?
    public var repack: Bool?
    public var set: String?
    public var current: String?
    public var new: String?
    public var otherMacStopped: Bool?
    public var maxReplacedOrDeleted: Int?
    public var words: String?
    public var now: Bool?
    public var scheduled: Bool?
    public var uid: Int64?
    public var deletedAt: Int64?
    public var toTop: Bool?
    public var ask: SharingAsk?

    public init(cmd: String) { self.cmd = cmd }

    public static let status = ControlRequest(cmd: "status")
    public static let changes = ControlRequest(cmd: "changes")
    /// What an upload that nobody looks at first would do now. It leaves out files that are not
    /// surely complete.
    public static let scheduledChanges: ControlRequest = {
        var r = ControlRequest(cmd: "changes")
        r.scheduled = true
        return r
    }()
    public static let pins = ControlRequest(cmd: "pins")
    public static let checkPause = ControlRequest(cmd: "check_pause")
    public static let uploadPause = ControlRequest(cmd: "upload_pause")
    public static let uploadResume = ControlRequest(cmd: "upload_resume")
    public static let uploadStop = ControlRequest(cmd: "upload_stop")
    public static let repairPlan = ControlRequest(cmd: "repair_plan")
    public static let storage = ControlRequest(cmd: "storage")
    /// New recovery words for a vault that nobody has the words of.
    public static let newKit = ControlRequest(cmd: "new_kit")
    /// The person has seen the status's notes.
    public static let clearNotes = ControlRequest(cmd: "clear_notes")
    public static let sync = ControlRequest(cmd: "sync")
    public static let deleted = ControlRequest(cmd: "deleted")
    public static let inspect = ControlRequest(cmd: "inspect")
    /// What Resume Upload would publish and remove (work an interruption left).
    public static let resumePlan = ControlRequest(cmd: "resume_plan")
    /// Preview making this Mac the vault's only writer.
    public static let takeoverPlan = ControlRequest(cmd: "takeover_plan")
    /// Preview publishing this Mac's catalog because storage lost the current one.
    public static let catalogRecoveryPlan = ControlRequest(cmd: "catalog_recovery_plan")

    public static func resume(token: UInt64) -> ControlRequest {
        var r = ControlRequest(cmd: "resume")
        r.token = token
        return r
    }

    /// `otherMacStopped` is the person's confirmation that LockTight stopped on the old writer.
    public static func takeOver(token: UInt64, otherMacStopped: Bool) -> ControlRequest {
        var r = ControlRequest(cmd: "take_over")
        r.token = token
        r.otherMacStopped = otherMacStopped
        return r
    }

    public static func catalogRecovery(token: UInt64) -> ControlRequest {
        var r = ControlRequest(cmd: "catalog_recovery")
        r.token = token
        return r
    }

    /// Preview Clean Up: deleted files removed for good (nil: all of them) and, with `repack`,
    /// half-empty blobs rewritten.
    public static func cleanupPlan(olderThanDays: UInt64?, repack: Bool) -> ControlRequest {
        var r = ControlRequest(cmd: "cleanup_plan")
        r.olderThanDays = olderThanDays
        r.repack = repack
        return r
    }

    /// Run the Clean Up previewed with this token (in the background).
    public static func cleanup(token: UInt64, olderThanDays: UInt64?, repack: Bool) -> ControlRequest {
        var r = cleanupPlan(olderThanDays: olderThanDays, repack: repack)
        r.cmd = "cleanup"
        r.token = token
        return r
    }

    /// Restore exactly this deleted item, to where it was or into the top folder.
    public static func restore(_ item: DeletedItem, toTop: Bool = false) -> ControlRequest {
        var r = ControlRequest(cmd: "restore")
        r.path = item.path
        if let uid = item.uid {
            r.uid = uid
            r.deletedAt = item.deletedAt
        }
        if toTop { r.toTop = true }
        return r
    }

    /// Parity settings; `set` changes them first ("40+2", or "off").
    public static func parity(set: String? = nil) -> ControlRequest {
        var r = ControlRequest(cmd: "parity")
        r.set = set
        return r
    }

    /// Name the open vault (an empty name takes it away).
    public static func name(_ name: String) -> ControlRequest {
        var r = ControlRequest(cmd: "name")
        r.set = name
        return r
    }

    public static func passwd(current: String, new: String) -> ControlRequest {
        var r = ControlRequest(cmd: "passwd")
        r.current = current
        r.new = new
        return r
    }

    /// Upload the staged Finder changes previewed with this token (in the background). The
    /// mount checks the token again under the write lock: if anything changed since the
    /// preview, nothing is written.
    public static func commit(token: UInt64) -> ControlRequest {
        var r = ControlRequest(cmd: "commit")
        r.token = token
        r.background = true
        return r
    }

    /// The upload of the schedule. The mount makes the plan itself, and refuses it if it deletes or
    /// replaces more files than the limit (nil: the person set none).
    public static func scheduledCommit(maxReplacedOrDeleted: Int?) -> ControlRequest {
        var r = ControlRequest(cmd: "commit")
        r.background = true
        r.scheduled = true
        r.maxReplacedOrDeleted = maxReplacedOrDeleted
        return r
    }

    public static func discard(_ path: String? = nil) -> ControlRequest {
        var r = ControlRequest(cmd: "discard")
        r.path = path
        return r
    }

    /// Lock. Refused while a job runs, unless `now`: that stops the job, and the vault's process
    /// ends within 12 seconds, whatever it waits for.
    public static func unmount(now: Bool = false) -> ControlRequest {
        var r = ControlRequest(cmd: "unmount")
        r.now = now ? true : nil
        return r
    }

    /// Show that the person has the vault's 24 recovery words.
    public static func confirmKit(words: String) -> ControlRequest {
        var r = ControlRequest(cmd: "confirm_kit")
        r.words = words
        return r
    }

    /// Keep a Finder edit that is held back as it is.
    public static func keepIncomplete(_ path: String) -> ControlRequest {
        var r = ControlRequest(cmd: "keep_incomplete")
        r.path = path
        return r
    }

    public static func uploadPlan(paths: [String], dest: String) -> ControlRequest {
        var r = ControlRequest(cmd: "upload_plan")
        r.paths = paths
        r.dest = dest
        return r
    }

    public static func upload(token: UInt64) -> ControlRequest {
        var r = ControlRequest(cmd: "upload")
        r.token = token
        return r
    }

    public static func checkPlan(sample: Double? = nil, restart: Bool = false) -> ControlRequest {
        var r = ControlRequest(cmd: "check_plan")
        r.sample = sample
        r.restart = restart
        return r
    }

    public static func checkStart(sample: Double? = nil, maxRate: UInt64? = nil,
                                  restart: Bool = false) -> ControlRequest
    {
        var r = ControlRequest(cmd: "check_start")
        r.sample = sample
        r.maxRate = maxRate
        r.restart = restart
        return r
    }

    public static func repair(token: UInt64) -> ControlRequest {
        var r = ControlRequest(cmd: "repair")
        r.token = token
        return r
    }

    /// Keep `path` offline. It is noted at once and downloaded while the vault is open.
    public static func pin(_ path: String) -> ControlRequest {
        var r = ControlRequest(cmd: "pin")
        r.path = path
        r.background = true
        return r
    }

    public static func unpin(_ path: String) -> ControlRequest {
        var r = ControlRequest(cmd: "unpin")
        r.path = path
        return r
    }

    public static func mode(_ m: InternetMode) -> ControlRequest {
        var r = ControlRequest(cmd: "mode")
        r.mode = m.rawValue
        return r
    }

    public static func zipFolders(_ on: Bool) -> ControlRequest {
        var r = ControlRequest(cmd: "zip_folders")
        r.on = on
        return r
    }

    public static func cache(ssdCap: UInt64? = nil, ramCap: UInt64? = nil,
                             clear: Bool = false) -> ControlRequest
    {
        var r = ControlRequest(cmd: "cache")
        r.ssdCap = ssdCap
        r.ramCap = ramCap
        r.clear = clear
        return r
    }

    public func json() throws -> Data {
        try LT.encoder.encode(self)
    }
}

struct Envelope<T: Decodable>: Decodable {
    var ok: Bool
    var error: String?
    var data: T?
}

/// Talks to a running mount over its Unix control socket (JSON lines; the mount accepts only
/// connections from the same user).
public struct ControlClient: Sendable {
    public let socketPath: String

    public init(socketPath: String) { self.socketPath = socketPath }

    /// Send a request and decode the reply's `data`.
    public func send<T: Decodable>(_ req: ControlRequest, as type: T.Type,
                                   timeout: TimeInterval = 15) async throws -> T
    {
        let line = try req.json() + Data("\n".utf8)
        let path = socketPath
        let reply: Data = try await withCheckedThrowingContinuation { cont in
            DispatchQueue.global(qos: .userInitiated).async {
                do {
                    cont.resume(returning: try ControlClient.roundTrip(path, line, timeout))
                } catch {
                    cont.resume(throwing: error)
                }
            }
        }
        let env: Envelope<T>
        do {
            env = try LT.decoder.decode(Envelope<T>.self, from: reply)
        } catch {
            // A failure reply has `data: null`, which a non-optional T cannot decode.
            if let e = try? LT.decoder.decode(Envelope<JSONValue>.self, from: reply), !e.ok {
                throw LTError.control(e.error ?? "request failed")
            }
            throw LTError.control("could not read the mount's reply to \(req.cmd): \(error)")
        }
        guard env.ok else { throw LTError.control(env.error ?? "request failed") }
        guard let data = env.data else {
            throw LTError.control("the mount sent no data for \(req.cmd)")
        }
        return data
    }

    /// Send a request whose reply doesn't matter beyond success.
    public func send(_ req: ControlRequest, timeout: TimeInterval = 15) async throws {
        _ = try await send(req, as: JSONValue.self, timeout: timeout)
    }

    /// The password of a share.
    public func sharePassword(_ id: String) async throws -> String {
        try await send(.sharing(.password(id)), as: SharePassword.self).password
    }

    /// Send a request and block until it is done, for the moments before the Mac sleeps. Whether the
    /// mount did it in this time.
    public func sendNow(_ req: ControlRequest, within seconds: TimeInterval) -> Bool {
        guard let line = try? req.json() + Data("\n".utf8),
              let reply = try? ControlClient.roundTrip(socketPath, line, seconds),
              let env = try? LT.decoder.decode(Envelope<JSONValue>.self, from: reply) else { return false }
        return env.ok
    }

    /// Send a request without waiting for the answer. Blocks for 2 seconds at most. Nil if the mount
    /// does not take it. Keep the result until the request has done its work: the mount asks macOS who
    /// sent it, and refuses one whose sender has hung up.
    public func ask(_ req: ControlRequest) -> OpenRequest? {
        guard let line = try? req.json() + Data("\n".utf8),
              let fd = try? ControlClient.sendLine(socketPath, line, 2) else { return nil }
        return OpenRequest(fd: fd)
    }

    /// A request that was sent, with its connection.
    public final class OpenRequest: Sendable {
        private let fd: Int32
        init(fd: Int32) { self.fd = fd }
        deinit { close(fd) }
    }

    static func roundTrip(_ path: String, _ line: Data, _ timeout: TimeInterval) throws -> Data {
        let fd = try sendLine(path, line, timeout)
        defer { close(fd) }
        var reply = Data()
        var chunk = [UInt8](repeating: 0, count: 64 * 1024)
        while true {
            let n = read(fd, &chunk, chunk.count)
            if n < 0 {
                if errno == EINTR { continue }
                if errno == EAGAIN || errno == EWOULDBLOCK {
                    throw LTError.control("the mount did not answer within \(Int(timeout)) s")
                }
                throw LTError.control("reading from the mount: \(String(cString: strerror(errno)))")
            }
            if n == 0 { break }
            reply.append(contentsOf: chunk[0..<n])
            if let nl = reply.firstIndex(of: UInt8(ascii: "\n")) {
                return reply[reply.startIndex..<nl]
            }
        }
        guard !reply.isEmpty else { throw LTError.control("the mount closed the connection") }
        return reply
    }

    /// Connects and sends. The caller closes the socket.
    private static func sendLine(_ path: String, _ line: Data, _ timeout: TimeInterval) throws -> Int32 {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw LTError.control("socket: \(String(cString: strerror(errno)))") }
        var sent = false
        defer { if !sent { close(fd) } }
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        var tv = timeval(tv_sec: Int(timeout), tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8)
        let cap = MemoryLayout.size(ofValue: addr.sun_path)
        guard bytes.count < cap else { throw LTError.control("socket path too long: \(path)") }
        withUnsafeMutableBytes(of: &addr.sun_path) { buf in
            for (i, b) in bytes.enumerated() { buf[i] = b }
            buf[bytes.count] = 0
        }
        let len = socklen_t(MemoryLayout<sockaddr_un>.size)
        let rc = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, len) }
        }
        guard rc == 0 else {
            throw LTError.notFound("the mount is not running (\(String(cString: strerror(errno))))")
        }

        try line.withUnsafeBytes { (buf: UnsafeRawBufferPointer) in
            var off = 0
            while off < buf.count {
                let n = write(fd, buf.baseAddress! + off, buf.count - off)
                if n < 0 {
                    if errno == EINTR { continue }
                    throw LTError.control("sending to the mount: \(String(cString: strerror(errno)))")
                }
                off += n
            }
        }
        sent = true
        return fd
    }
}
