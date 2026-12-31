import Foundation
import SystemConfiguration

// Local sharing: folders of the open vault for other devices in the local network. The mount runs
// the server and keeps the settings. These are the questions the app asks it, and its answers.

/// What people can do with a shared folder.
public enum ShareMode: String, Codable, CaseIterable, Identifiable, Sendable {
    case readOnly = "read_only"
    case readWrite = "read_write"
    case dropBox = "drop_box"

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .readOnly: return "Read Only"
        case .readWrite: return "Read and Write"
        case .dropBox: return "Drop-Box"
        }
    }

    public var explanation: String {
        switch self {
        case .readOnly: return "Other devices can open and copy the files. They cannot change anything."
        case .readWrite: return "Other devices can also add, change, move and delete files. The changes wait on this Mac, like your own ones in Finder, until they are uploaded."
        case .dropBox: return "Other devices can only put new files in. They cannot see what is in the folder, and they cannot replace anything. This works with apps for WebDAV."
        }
    }

    public var symbol: String {
        switch self {
        case .readOnly: return "eye"
        case .readWrite: return "pencil"
        case .dropBox: return "tray.and.arrow.down"
        }
    }
}

/// What happens to sharing when the vault is locked.
public enum ShareLockBehavior: String, Codable, CaseIterable, Identifiable, Sendable {
    case resetOff = "reset_off"
    case stayOn = "stay_on_when_unlocked"

    public var id: String { rawValue }
    public var title: String {
        switch self {
        case .resetOff: return "Turn Sharing Off"
        case .stayOn: return "Share Again After Unlocking"
        }
    }
}

/// Who may connect, before anybody is asked for a password.
public enum ShareAccess: String, Codable, CaseIterable, Identifiable, Sendable {
    case allowlist, blocklist

    public var id: String { rawValue }
    public var title: String {
        switch self {
        case .allowlist: return "Only Devices I Allow"
        case .blocklist: return "All Devices, Except Blocked Ones"
        }
    }
}

public struct Share: Codable, Equatable, Identifiable, Sendable {
    public var id: String
    /// Its name, which is a part of its address.
    public var slug: String
    /// The folder in the vault. "/" is all of it.
    public var rootPath: String
    public var mode: ShareMode
    public var username: String
    public var enabled: Bool
    /// Why LockTight switched it off.
    public var disabledReason: String?

    public init(id: String, slug: String, rootPath: String, mode: ShareMode, username: String,
                enabled: Bool = true, disabledReason: String? = nil)
    {
        self.id = id
        self.slug = slug
        self.rootPath = rootPath
        self.mode = mode
        self.username = username
        self.enabled = enabled
        self.disabledReason = disabledReason
    }

    public var isWholeVault: Bool { rootPath == "/" }
}

/// A share that is added or changed. Without a password it keeps the one that it has.
public struct ShareDraft: Encodable, Equatable, Sendable {
    public var id: String?
    public var slug: String
    public var rootPath: String
    public var mode: ShareMode
    public var username: String
    public var password: String?

    public init(id: String? = nil, slug: String, rootPath: String, mode: ShareMode = .readOnly,
                username: String, password: String? = nil)
    {
        self.id = id
        self.slug = slug
        self.rootPath = rootPath
        self.mode = mode
        self.username = username
        self.password = password
    }

    /// What is wrong with the name of a share, or nil. The mount has the same rule.
    public static func problem(slug: String, others: [Share], id: String? = nil) -> String? {
        let s = slug.trimmingCharacters(in: .whitespaces).lowercased()
        if s.isEmpty { return "It needs a name." }
        if s.utf8.count > ShareNames.longest { return "At most \(ShareNames.longest) characters." }
        if !s.utf8.allSatisfy(ShareNames.isAllowed) {
            return "It is a part of the address, so it can only have the letters a to z, digits, \"-\" and \"_\"."
        }
        if others.contains(where: { $0.slug == s && $0.id != id }) { return "Another shared folder has this name." }
        return nil
    }

    public static func problem(username: String) -> String? {
        if username.trimmingCharacters(in: .whitespaces).isEmpty { return "It needs a user name." }
        if username.contains(":") { return "There cannot be a colon in the user name." }
        return username.utf8.count > 128 ? "The user name is too long." : nil
    }

    public static func problem(password: String) -> String? {
        if password.unicodeScalars.count < 8 { return "The password needs at least 8 characters." }
        return password.utf8.count > 128 ? "The password is too long." : nil
    }
}

/// Settings to change. What is nil stays as it is.
public struct SharingChange: Encodable, Equatable, Sendable {
    public var port: Int?
    public var lockBehavior: ShareLockBehavior?
    /// 0 is never.
    public var idleAutoOffMinutes: Int?
    public var preventIdleSleep: Bool?
    public var advertiseBonjour: Bool?
    /// Empty: all local and private networks.
    public var bindInterfaces: [String]?
    public var aclMode: ShareAccess?
    /// Also let in programs that do not have TLS 1.3.
    public var allowTls12: Bool?

    public init(port: Int? = nil, lockBehavior: ShareLockBehavior? = nil, idleAutoOffMinutes: Int? = nil,
                preventIdleSleep: Bool? = nil, advertiseBonjour: Bool? = nil, bindInterfaces: [String]? = nil,
                aclMode: ShareAccess? = nil, allowTls12: Bool? = nil)
    {
        self.port = port
        self.lockBehavior = lockBehavior
        self.idleAutoOffMinutes = idleAutoOffMinutes
        self.preventIdleSleep = preventIdleSleep
        self.advertiseBonjour = advertiseBonjour
        self.bindInterfaces = bindInterfaces
        self.aclMode = aclMode
        self.allowTls12 = allowTls12
    }
}

/// One page of the list of devices.
public struct DeviceQuery: Encodable, Equatable, Sendable {
    public enum Sort: String, Encodable, CaseIterable, Identifiable, Sendable {
        case newest = "last_seen_desc"
        case oldest = "last_seen_asc"
        case address = "ip_asc"
        case addressDown = "ip_desc"
        public var id: String { rawValue }
        public var title: String {
            switch self {
            case .newest: return "Last Seen"
            case .oldest: return "Oldest First"
            case .address: return "Address"
            case .addressDown: return "Address, Descending"
            }
        }
    }

    public enum Filter: String, Encodable, CaseIterable, Identifiable, Sendable {
        case all, active, blocked
        public var id: String { rawValue }
        public var title: String {
            switch self {
            case .all: return "All"
            case .active: return "Connected"
            case .blocked: return "Blocked"
            }
        }
    }

    public var page: Int
    public var pageSize = 50
    public var sort: Sort
    public var filter: Filter
    /// The device whose last events are wanted too.
    public var expandIp: String?

    public init(page: Int = 0, sort: Sort = .newest, filter: Filter = .all, expandIp: String? = nil) {
        self.page = page
        self.sort = sort
        self.filter = filter
        self.expandIp = expandIp
    }
}

/// One question about sharing. Every change is answered with the new `SharingState`.
public struct SharingAsk: Encodable, Equatable, Sendable {
    public var `do`: String
    public var on: Bool?
    public var change: SharingChange?
    public var share: ShareDraft?
    public var id: String?
    public var query: DeviceQuery?
    public var address: String?
    public var interface: String?

    init(_ what: String, on: Bool? = nil, change: SharingChange? = nil, share: ShareDraft? = nil, id: String? = nil,
         query: DeviceQuery? = nil, address: String? = nil, interface: String? = nil)
    {
        self.do = what
        self.on = on
        self.change = change
        self.share = share
        self.id = id
        self.query = query
        self.address = address
        self.interface = interface
    }

    public static let state = SharingAsk("state")
    public static func turn(_ on: Bool) -> SharingAsk { SharingAsk("turn", on: on) }
    public static func set(_ c: SharingChange) -> SharingAsk { SharingAsk("set", change: c) }
    /// Add a share, or change the one with this id.
    public static func share(_ s: ShareDraft) -> SharingAsk { SharingAsk("share", share: s) }
    public static func shareOn(_ id: String, _ on: Bool) -> SharingAsk { SharingAsk("share_on", on: on, id: id) }
    public static func removeShare(_ id: String) -> SharingAsk { SharingAsk("remove_share", id: id) }
    /// The password of a share. It is in no other answer.
    public static func password(_ id: String) -> SharingAsk { SharingAsk("password", id: id) }
    public static func devices(_ q: DeviceQuery) -> SharingAsk { SharingAsk("devices", query: q) }
    public static let clearDevices = SharingAsk("clear_devices")
    public static func allow(_ address: String) -> SharingAsk { SharingAsk("allow", address: address) }
    /// Every device in the networks of one connection, by whichever address it comes in.
    public static func allowNetwork(_ interface: String) -> SharingAsk { SharingAsk("allow_network", interface: interface) }
    /// Keep out an address or a network, and end its connections.
    public static func block(_ address: String) -> SharingAsk { SharingAsk("block", address: address) }
    public static func removeRule(_ address: String) -> SharingAsk { SharingAsk("remove_rule", address: address) }
    /// Every device has to accept it again.
    public static let newCertificate = SharingAsk("new_certificate")
    /// Begin with new settings, because the ones on this Mac cannot be read.
    public static let startOver = SharingAsk("start_over")
    /// The Mac goes to sleep, or it is awake again.
    public static let sleep = SharingAsk("sleep")
    public static let awake = SharingAsk("awake")
}

extension ControlRequest {
    public static func sharing(_ ask: SharingAsk) -> ControlRequest {
        var r = ControlRequest(cmd: "sharing")
        r.ask = ask
        return r
    }
}

/// What the page shows. It has no passwords.
public struct SharingState: Codable, Equatable, Sendable {
    public var on: Bool
    /// Why it is off or does not work, although the person did not switch it off.
    public var notice: String?
    /// The settings on this Mac cannot be read. Nothing can be changed before Start Over.
    public var unreadable: String?
    /// Why the last change will be lost when the vault is locked.
    public var unsaved: String?
    public var port: Int
    public var lockBehavior: ShareLockBehavior
    /// 0 is never.
    public var idleAutoOffMinutes: Int
    public var preventIdleSleep: Bool
    public var advertiseBonjour: Bool
    public var bonjourProblem: String?
    public var bindInterfaces: [String]
    public var aclMode: ShareAccess
    public var allowlist: [String]
    public var blocklist: [String]
    /// Programs that do not have TLS 1.3 are let in too. Nil: the helper is from a version that always
    /// turns them away.
    public var allowTls12: Bool?
    public var shares: [Share]
    /// The name of this Mac in the local network, such as "my-mac.local".
    public var hostName: String?
    public var networks: [ShareNetwork]
    public var certificate: ShareCertificate?

    public init(on: Bool = false, shares: [Share] = [], networks: [ShareNetwork] = []) {
        self.on = on
        port = 8443
        lockBehavior = .resetOff
        idleAutoOffMinutes = 60
        preventIdleSleep = false
        advertiseBonjour = false
        bindInterfaces = []
        aclMode = .allowlist
        allowlist = []
        blocklist = []
        allowTls12 = false
        self.shares = shares
        self.networks = networks
    }

    /// Whether a device could come in now, if nothing on this Mac keeps it out.
    public var reachesOthers: Bool {
        on && networks.contains { $0.used && $0.works && $0.kind != .thisMac }
    }

    /// The ways to one share, the easiest one first: by the Mac's name, then by its addresses.
    public func ways(to share: Share) -> [ShareWay] {
        let used = networks.filter(\.used)
        var out: [ShareWay] = []
        if let hostName, let first = used.first(where: { $0.kind == .lan && $0.works }) {
            out.append(ShareWay(host: hostName, port: port, slug: share.slug, network: first, isName: true))
        }
        for n in used {
            for a in n.addresses where a.error == nil {
                out.append(ShareWay(host: a.ip, port: port, slug: share.slug, network: n, isName: false))
            }
        }
        return out
    }
}

/// One connection of this Mac, such as Wi-Fi.
public struct ShareNetwork: Codable, Equatable, Identifiable, Sendable {
    public enum Kind: String, Codable, Sendable {
        case lan, tailscale, netbird, vpn, virtual
        case thisMac = "this_mac"

        public init(from decoder: Decoder) throws {
            self = Kind(rawValue: try decoder.singleValueContainer().decode(String.self)) ?? .vpn
        }
    }

    public struct Address: Codable, Equatable, Sendable {
        public var ip: String
        /// The network that it is in, as a rule for the list of allowed devices.
        public var network: String
        /// Why nobody can come in by it.
        public var error: String?

        public init(ip: String, network: String, error: String? = nil) {
            self.ip = ip
            self.network = network
            self.error = error
        }
    }

    /// macOS's name for it, such as "en0".
    public var interface: String
    public var kind: Kind
    /// Sharing uses it, if it is on.
    public var used: Bool
    public var addresses: [Address]

    public init(interface: String, kind: Kind, used: Bool = true, addresses: [Address]) {
        self.interface = interface
        self.kind = kind
        self.used = used
        self.addresses = addresses
    }

    public var id: String { interface }
    public var works: Bool { addresses.contains { $0.error == nil } }

    /// What people call it. `names`: what macOS calls its connections in System Settings.
    public func title(_ names: [String: String]) -> String {
        switch kind {
        case .lan: return names[interface] ?? "Network \(interface)"
        case .tailscale: return "Tailscale"
        case .netbird: return "NetBird"
        case .vpn: return names[interface] ?? "Private network (\(interface))"
        case .virtual: return "Virtual machines (\(interface))"
        case .thisMac: return "This Mac only"
        }
    }

    /// The connections of this Mac as System Settings names them: "en0" is "Wi-Fi".
    public static func systemNames() -> [String: String] {
        let all = SCNetworkInterfaceCopyAll() as? [SCNetworkInterface] ?? []
        var out: [String: String] = [:]
        for i in all {
            guard let bsd = SCNetworkInterfaceGetBSDName(i) as String?,
                  let name = SCNetworkInterfaceGetLocalizedDisplayName(i) as String? else { continue }
            out[bsd] = name
        }
        return out
    }
}

/// An address that a person can open on another device.
public struct ShareWay: Equatable, Identifiable, Sendable {
    public let url: String
    /// The parts of it. Apps such as Infuse ask for each of them.
    public let host: String
    public let port: Int
    public let path: String
    public let network: ShareNetwork
    /// By the name of this Mac. It stays the same when the address changes, and only devices in the
    /// same local network know it.
    public let isName: Bool

    init(host: String, port: Int, slug: String, network: ShareNetwork, isName: Bool) {
        url = "https://\(host.contains(":") ? "[\(host)]" : host):\(port)/\(slug)/"
        self.host = host
        self.port = port
        path = slug
        self.network = network
        self.isName = isName
    }

    public var id: String { url }

    /// The Files app of GNOME does not take an address that begins with "https".
    public var davs: String { "davs" + url.dropFirst("https".count) }
}

public struct ShareCertificate: Codable, Equatable, Sendable {
    /// SHA-256, as devices show it.
    public var fingerprint: String
    public var createdAt: Int64
    public var expiresAt: Int64
    /// It ends within a month, or it has ended.
    public var endsSoon: Bool
    /// Addresses that this Mac has now and that are not in it.
    public var missing: [String]

    public init(fingerprint: String, createdAt: Int64, expiresAt: Int64, endsSoon: Bool = false, missing: [String] = []) {
        self.fingerprint = fingerprint
        self.createdAt = createdAt
        self.expiresAt = expiresAt
        self.endsSoon = endsSoon
        self.missing = missing
    }

    public var needsUpdate: Bool { endsSoon || !missing.isEmpty }
}

/// What came of an attempt to connect.
public enum ShareOutcome: String, Codable, Sendable {
    case connected, allowed
    case notAllowed = "blocked_not_allowlisted"
    case blocked = "blocked_by_blocklist"
    case blockedInternet = "blocked_public_ip"
    case wrongLogin = "auth_failed"
    case tooManyTries = "rate_limited"
    case noTls = "tls_failed"
    case oldTls = "old_tls"
    case tooMany = "too_many_connections"
    case unknown

    public init(from decoder: Decoder) throws {
        self = ShareOutcome(rawValue: try decoder.singleValueContainer().decode(String.self)) ?? .unknown
    }

    public var text: String {
        switch self {
        case .connected: return "Connected"
        case .allowed: return "Let in"
        case .notAllowed: return "Not allowed yet"
        case .blocked: return "Blocked"
        case .blockedInternet: return "Refused: from the internet"
        case .wrongLogin: return "Wrong user name or password"
        case .tooManyTries: return "Too many wrong tries, waits a few minutes"
        case .noTls: return "No secure connection: the device did not accept the certificate"
        case .oldTls: return "No secure connection: the encryption of the device is too old"
        case .tooMany: return "Too many connections at once"
        case .unknown: return "Something else"
        }
    }
}

public struct ShareDevice: Codable, Equatable, Identifiable, Sendable {
    public enum Network: String, Codable, Sendable {
        case loopback, lan, vpn, `public`
        case ipv6Local = "ipv6_local"

        public init(from decoder: Decoder) throws {
            self = Network(rawValue: try decoder.singleValueContainer().decode(String.self)) ?? .public
        }

        public var title: String {
            switch self {
            case .loopback: return "This Mac"
            case .lan, .ipv6Local: return "Local network"
            case .vpn: return "VPN"
            case .public: return "Internet"
            }
        }
    }

    public struct Event: Codable, Equatable, Sendable {
        public var timestamp: Int64
        public var shareSlug: String?
        public var method: String?
        public var outcome: ShareOutcome

        public init(timestamp: Int64, shareSlug: String? = nil, method: String? = nil, outcome: ShareOutcome) {
            self.timestamp = timestamp
            self.shareSlug = shareSlug
            self.method = method
            self.outcome = outcome
        }
    }

    public var ip: String
    public var network: Network
    public var activeConnections: Int
    public var attemptCount: UInt64
    public var lastSeen: Int64
    public var lastOutcome: ShareOutcome
    public var events: [Event]?
    /// The rules let it in now, whatever happened the last time.
    public var allowed: Bool
    /// Somebody blocked it, or it comes from the internet.
    public var blocked: Bool

    public init(ip: String, network: Network = .lan, activeConnections: Int = 0, attemptCount: UInt64 = 1,
                lastSeen: Int64, lastOutcome: ShareOutcome, events: [Event]? = nil, allowed: Bool, blocked: Bool = false)
    {
        self.ip = ip
        self.network = network
        self.activeConnections = activeConnections
        self.attemptCount = attemptCount
        self.lastSeen = lastSeen
        self.lastOutcome = lastOutcome
        self.events = events
        self.allowed = allowed
        self.blocked = blocked
    }

    public var id: String { ip }
    public var isConnected: Bool { activeConnections > 0 }

    /// In a few words, how things stand with it now.
    public enum Standing: Equatable, Sendable { case connected, allowed, waiting, blocked, wrongLogin, oldTls, trouble }

    public var standing: Standing {
        if isConnected { return .connected }
        if allowed {
            switch lastOutcome {
            case .wrongLogin, .tooManyTries: return .wrongLogin
            case .oldTls: return .oldTls
            case .noTls, .tooMany: return .trouble
            default: return .allowed
            }
        }
        return blocked ? .blocked : .waiting
    }
}

public struct ShareDevices: Codable, Equatable, Sendable {
    public var page: Int
    public var pageSize: Int
    public var totalPages: Int
    public var totalMatching: Int
    public var totalTracked: Int
    public var activeClients: Int
    public var items: [ShareDevice]

    public init(items: [ShareDevice] = [], page: Int = 0, totalPages: Int = 1, totalMatching: Int? = nil) {
        self.page = page
        pageSize = 50
        self.totalPages = totalPages
        self.totalMatching = totalMatching ?? items.count
        totalTracked = self.totalMatching
        activeClients = items.filter(\.isConnected).count
        self.items = items
    }
}

struct SharePassword: Decodable {
    var password: String
}

/// A few words about sharing in the mount's status.
public struct SharingSummary: Codable, Equatable, Sendable {
    public var on: Bool
    /// Shares that are switched on.
    public var shares: Int
    /// Devices that are connected now.
    public var clients: Int
    /// Devices that were turned away in the last minutes, because nobody has allowed them.
    public var waiting: Int
    /// There is something that the person should know, on the page.
    public var notice: Bool
    /// The Mac should not fall asleep by itself while it is on.
    public var keepAwake: Bool

    public init(on: Bool, shares: Int = 0, clients: Int = 0, waiting: Int = 0, notice: Bool = false, keepAwake: Bool = false) {
        self.on = on
        self.shares = shares
        self.clients = clients
        self.waiting = waiting
        self.notice = notice
        self.keepAwake = keepAwake
    }

    /// "2 folders, 1 device connected".
    public var text: String {
        let folders = shares == 1 ? "1 folder" : "\(shares) folders"
        switch clients {
        case 0: return "\(folders), no device connected"
        case 1: return "\(folders), 1 device connected"
        default: return "\(folders), \(clients) devices connected"
        }
    }
}

/// Names and passwords that LockTight suggests.
public enum ShareNames {
    static let longest = 48

    static func isAllowed(_ b: UInt8) -> Bool {
        (UInt8(ascii: "a")...UInt8(ascii: "z")).contains(b) || (UInt8(ascii: "0")...UInt8(ascii: "9")).contains(b)
            || b == UInt8(ascii: "-") || b == UInt8(ascii: "_")
    }

    /// A name for the address of a folder: "Müller Photos (2026)" is "muller-photos-2026".
    public static func suggest(folder path: String, others: [Share]) -> String {
        let last = path.split(separator: "/").last.map(String.init) ?? "vault"
        let latin = (last.applyingTransform(.toLatin, reverse: false) ?? last)
            .folding(options: [.diacriticInsensitive, .caseInsensitive, .widthInsensitive], locale: Locale(identifier: "en_US_POSIX"))
            .lowercased()
        let words = latin.unicodeScalars.split { $0.value > 127 || !isAllowed(UInt8($0.value)) || $0 == "-" }
        var name = words.map(String.init).joined(separator: "-")
        // Room for a number.
        name = String(name.prefix(longest - 4)).trimmingCharacters(in: CharacterSet(charactersIn: "-_"))
        if name.isEmpty { name = "folder" }
        let taken = Set(others.map(\.slug))
        if !taken.contains(name) { return name }
        return (2...).lazy.map { "\(name)-\($0)" }.first { !taken.contains($0) }!
    }

    /// 16 characters in groups of four, without the ones that look alike. About 79 bits.
    public static func newPassword() -> String {
        let clear = Array("abcdefghjkmnpqrstuvwxyz23456789")
        var random = SystemRandomNumberGenerator()
        let groups = (0..<4).map { _ in String((0..<4).map { _ in clear.randomElement(using: &random)! }) }
        return groups.joined(separator: "-")
    }
}
