import Foundation
import XCTest
@testable import LockTightKit

final class SharingTests: XCTestCase {
    func testRequests() throws {
        func s(_ a: SharingAsk) throws -> String { String(decoding: try ControlRequest.sharing(a).json(), as: UTF8.self) }
        XCTAssertEqual(try s(.state), #"{"ask":{"do":"state"},"cmd":"sharing"}"#)
        XCTAssertEqual(try s(.turn(false)), #"{"ask":{"do":"turn","on":false},"cmd":"sharing"}"#)
        XCTAssertEqual(try s(.set(SharingChange(idleAutoOffMinutes: 0, bindInterfaces: []))),
                       #"{"ask":{"change":{"bind_interfaces":[],"idle_auto_off_minutes":0},"do":"set"},"cmd":"sharing"}"#)
        XCTAssertEqual(try s(.set(SharingChange(lockBehavior: .stayOn, aclMode: .blocklist))),
                       #"{"ask":{"change":{"acl_mode":"blocklist","lock_behavior":"stay_on_when_unlocked"},"do":"set"},"cmd":"sharing"}"#)
        XCTAssertEqual(try s(.set(SharingChange(allowTls12: true))),
                       #"{"ask":{"change":{"allow_tls12":true},"do":"set"},"cmd":"sharing"}"#)
        // Without a password a share keeps the one that it has.
        XCTAssertEqual(try s(.share(ShareDraft(id: "7", slug: "a", rootPath: "/A", mode: .dropBox, username: "u"))),
                       #"{"ask":{"do":"share","share":{"id":"7","mode":"drop_box","root_path":"\/A","slug":"a","username":"u"}},"cmd":"sharing"}"#)
        XCTAssertEqual(try s(.shareOn("7", true)), #"{"ask":{"do":"share_on","id":"7","on":true},"cmd":"sharing"}"#)
        XCTAssertEqual(try s(.allowNetwork("en0")), #"{"ask":{"do":"allow_network","interface":"en0"},"cmd":"sharing"}"#)
        XCTAssertEqual(try s(.devices(DeviceQuery(page: 2, sort: .address, filter: .blocked, expandIp: "::1"))),
                       #"{"ask":{"do":"devices","query":{"expand_ip":"::1","filter":"blocked","page":2,"page_size":50,"sort":"ip_asc"}},"cmd":"sharing"}"#)
        XCTAssertEqual(try s(.sleep), #"{"ask":{"do":"sleep"},"cmd":"sharing"}"#)
    }

    /// A vault that was opened by an earlier version, or in Terminal with one, is shown as well.
    func testAnEarlierHelperKnowsNothingOfTls12() throws {
        let of110 = #"""
            {"on":true,"port":8443,"lock_behavior":"reset_off","idle_auto_off_minutes":60,"prevent_idle_sleep":false,"advertise_bonjour":false,
             "bind_interfaces":[],"acl_mode":"allowlist","allowlist":[],"blocklist":[],"shares":[],"networks":[]}
            """#
        XCTAssertNil(try LT.decoder.decode(SharingState.self, from: Data(of110.utf8)).allowTls12)
        for on in [true, false] {
            let now = of110.replacingOccurrences(of: "{\"on\":true", with: "{\"allow_tls12\":\(on),\"on\":true")
            XCTAssertEqual(try LT.decoder.decode(SharingState.self, from: Data(now.utf8)).allowTls12, on)
        }
    }

    func testWaysToAShare() {
        let photos = Share(id: "1", slug: "photos", rootPath: "/Photos", mode: .readOnly, username: "p")
        let wifi = ShareNetwork(interface: "en0", kind: .lan, addresses: [
            .init(ip: "192.168.1.20", network: "192.168.1.0/24"),
            .init(ip: "fd12::20", network: "fd12::/64"),
            .init(ip: "192.168.9.9", network: "192.168.9.0/24", error: "The port is used by another program.")])
        let vm = ShareNetwork(interface: "bridge100", kind: .virtual, used: false,
                              addresses: [.init(ip: "192.168.64.1", network: "192.168.64.0/24")])
        var s = SharingState(on: true, shares: [photos], networks: [wifi, vm])
        s.port = 8444
        // The addresses that work, and none of a network that sharing does not use.
        XCTAssertEqual(s.ways(to: photos).map(\.url), ["https://192.168.1.20:8444/photos/", "https://[fd12::20]:8444/photos/"])
        // The same ones for the Files app of GNOME.
        XCTAssertEqual(s.ways(to: photos).map(\.davs), ["davs://192.168.1.20:8444/photos/", "davs://[fd12::20]:8444/photos/"])
        // In parts, for apps that ask for each of them. An address has no brackets then.
        XCTAssertEqual(s.ways(to: photos).map(\.host), ["192.168.1.20", "fd12::20"])
        XCTAssertEqual(s.ways(to: photos).map { "\($0.port) \($0.path)" }, ["8444 photos", "8444 photos"])
        s.hostName = "my-mac.local"
        XCTAssertEqual(s.ways(to: photos).map(\.url).first, "https://my-mac.local:8444/photos/")
        XCTAssertEqual(s.ways(to: photos).first?.host, "my-mac.local")
        XCTAssertEqual(s.ways(to: photos).map(\.isName), [true, false, false])
        // Devices in a VPN do not know the name of this Mac.
        s.networks = [ShareNetwork(interface: "utun4", kind: .tailscale, addresses: [.init(ip: "100.70.12.5", network: "100.64.0.0/10")])]
        XCTAssertEqual(s.ways(to: photos).map(\.url), ["https://100.70.12.5:8444/photos/"])
        s.networks = []
        XCTAssertEqual(s.ways(to: photos), [])
    }

    /// What the firewall of macOS 26 says, word for word.
    func testFirewall() async {
        let on = "Firewall is enabled. (State = 1) \n", off = "Firewall is disabled. (State = 0)\n"
        let all = "Firewall is blocking all non-essential incoming connections. (State = 2)\n"
        let some = "Firewall has block all state set to disabled.\n", none = "Firewall has block all state set to enabled.\n"
        let path = "/Applications/LockTight.app/Contents/Helpers/locktight"
        let no = "Incoming connection to \(path) is blocked. \n", yes = "Incoming connection to \(path) is permitted. \n"
        XCTAssertEqual(Firewall.blocks(state: on, all: some, rule: no), true)
        XCTAssertEqual(Firewall.blocks(state: on, all: some, rule: yes), false)
        XCTAssertEqual(Firewall.blocks(state: on, all: none, rule: yes), true)
        XCTAssertEqual(Firewall.blocks(state: all, all: none, rule: yes), true)
        // The rule stays in its list while it is off.
        XCTAssertEqual(Firewall.blocks(state: off, all: none, rule: no), false)
        // The name of a folder is not an answer.
        XCTAssertEqual(Firewall.blocks(state: on, all: some, rule: "Incoming connection to /is blocked/locktight is permitted. \n"), false)
        // Nobody is warned because of an answer that LockTight does not know.
        XCTAssertNil(Firewall.blocks(state: on, all: some, rule: "The application is not part of the firewall \n"))
        XCTAssertNil(Firewall.blocks(state: "", all: "", rule: no))
        // This Mac's own firewall answers, whatever it says.
        let real = await Firewall.blocks(URL(fileURLWithPath: "/usr/bin/true"))
        XCTAssertNotNil(real)
    }

    func testWhoCanComeIn() {
        let lan = ShareNetwork(interface: "en0", kind: .lan, addresses: [.init(ip: "192.168.1.20", network: "192.168.1.0/24")])
        let here = ShareNetwork(interface: "lo0", kind: .thisMac, addresses: [.init(ip: "127.0.0.1", network: "127.0.0.0/8")])
        XCTAssertTrue(SharingState(on: true, networks: [here, lan]).reachesOthers)
        XCTAssertFalse(SharingState(on: false, networks: [here, lan]).reachesOthers)
        XCTAssertFalse(SharingState(on: true, networks: [here]).reachesOthers)
        var unused = lan, taken = lan
        unused.used = false
        taken.addresses[0].error = "The port is used by another program."
        XCTAssertFalse(SharingState(on: true, networks: [here, unused]).reachesOthers)
        XCTAssertFalse(SharingState(on: true, networks: [here, taken]).reachesOthers)
    }

    func testSuggestedNames() {
        func name(_ path: String, _ taken: String...) -> String {
            ShareNames.suggest(folder: path, others: taken.map { Share(id: $0, slug: $0, rootPath: "/", mode: .readOnly, username: "") })
        }
        XCTAssertEqual(name("/Family/Müller Photos (2026)"), "muller-photos-2026")
        XCTAssertEqual(name("/사진"), "sajin")
        XCTAssertEqual(name("/Straße_7"), "strasse_7")
        XCTAssertEqual(name("/"), "vault")
        XCTAssertEqual(name("/🎉"), "folder")
        XCTAssertEqual(name("/--- Work ---"), "work")
        XCTAssertEqual(name("/Work", "work", "work-2"), "work-3")
        XCTAssertEqual(name("/" + String(repeating: "long ", count: 40)).count, ShareNames.longest - 4)
        for p in ["/Family/Müller Photos (2026)", "/사진", "/", "/🎉", "/日本語 フォルダ", "/ا ب", "/" + String(repeating: "x", count: 300)] {
            XCTAssertNil(ShareDraft.problem(slug: name(p), others: []), p)
            XCTAssertNil(ShareDraft.problem(username: name(p)), p)
        }
    }

    func testPasswords() {
        var seen = Set<String>()
        for _ in 0..<200 {
            let p = ShareNames.newPassword()
            XCTAssertNotNil(p.range(of: "^([a-hjkmnp-z2-9]{4}-){3}[a-hjkmnp-z2-9]{4}$", options: .regularExpression), p)
            XCTAssertNil(ShareDraft.problem(password: p))
            seen.insert(p)
        }
        XCTAssertEqual(seen.count, 200)
    }

    func testWhatIsWrongWithAShare() {
        let work = Share(id: "1", slug: "work", rootPath: "/Work", mode: .readOnly, username: "w")
        XCTAssertNil(ShareDraft.problem(slug: "work", others: [work], id: "1"))
        XCTAssertNil(ShareDraft.problem(slug: "work-2_b", others: [work]))
        for bad in ["", "  ", "Work", "wörk", "a b", "a/b", "..", "a.b", String(repeating: "a", count: 49)] {
            XCTAssertNotNil(ShareDraft.problem(slug: bad, others: [work]), bad)
        }
        XCTAssertNotNil(ShareDraft.problem(username: " "))
        XCTAssertNotNil(ShareDraft.problem(username: "a:b"))
        XCTAssertNil(ShareDraft.problem(username: "Jörg"))
        XCTAssertNotNil(ShareDraft.problem(password: "1234567"))
        XCTAssertNil(ShareDraft.problem(password: "12345678"))
        XCTAssertNotNil(ShareDraft.problem(password: String(repeating: "ü", count: 65)))
    }

    func testStandingOfADevice() {
        func d(_ last: ShareOutcome, allowed: Bool, blocked: Bool = false, open: Int = 0) -> ShareDevice.Standing {
            ShareDevice(ip: "192.168.1.5", activeConnections: open, lastSeen: 0, lastOutcome: last, allowed: allowed, blocked: blocked).standing
        }
        XCTAssertEqual(d(.notAllowed, allowed: false), .waiting)
        // Allowed since then, and it has not tried again.
        XCTAssertEqual(d(.notAllowed, allowed: true), .allowed)
        XCTAssertEqual(d(.wrongLogin, allowed: true), .wrongLogin)
        XCTAssertEqual(d(.tooManyTries, allowed: true), .wrongLogin)
        XCTAssertEqual(d(.noTls, allowed: true), .trouble)
        XCTAssertEqual(d(.oldTls, allowed: true), .oldTls)
        XCTAssertEqual(d(.oldTls, allowed: true, open: 1), .connected)
        XCTAssertEqual(d(.oldTls, allowed: false), .waiting)
        XCTAssertEqual(d(.allowed, allowed: true, open: 1), .connected)
        XCTAssertEqual(d(.blocked, allowed: false, blocked: true), .blocked)
        // The rule that counts is the one of now, and not how the last attempt ended.
        XCTAssertEqual(d(.blocked, allowed: false), .waiting)
        XCTAssertEqual(d(.allowed, allowed: false, blocked: true), .blocked)
    }

    /// A newer helper may say something that this app does not know. The page still works.
    func testUnknownWordsDecode() throws {
        let d = try LT.decoder.decode(ShareDevice.self, from: Data(#"""
            {"ip":"192.168.1.5","network":"moon","active_connections":0,"attempt_count":2,"last_seen":5,"last_outcome":"later","allowed":false,"blocked":false}
            """#.utf8))
        XCTAssertEqual(d.lastOutcome, .unknown)
        XCTAssertEqual(d.network, .public)
        let n = try LT.decoder.decode(ShareNetwork.self, from: Data(#"{"interface":"x0","kind":"moon","used":true,"addresses":[]}"#.utf8))
        XCTAssertEqual(n.kind, .vpn)
        XCTAssertFalse(n.works)
        // The status of a helper from before local sharing says nothing about it.
        XCTAssertNil(try LT.decoder.decode(Holder.self, from: Data("{}".utf8)).sharing)
    }

    private struct Holder: Decodable { var sharing: SharingSummary? }

    func testSummary() {
        XCTAssertEqual(SharingSummary(on: true, shares: 1).text, "1 folder, no device connected")
        XCTAssertEqual(SharingSummary(on: true, shares: 2, clients: 1).text, "2 folders, 1 device connected")
        XCTAssertEqual(SharingSummary(on: true, shares: 2, clients: 3).text, "2 folders, 3 devices connected")
    }
}

extension IntegrationTests {
    /// A port on this Mac that nobody uses now.
    static func freePort() -> Int {
        let s = socket(AF_INET, SOCK_STREAM, 0)
        defer { close(s) }
        var a = sockaddr_in()
        a.sin_family = sa_family_t(AF_INET)
        a.sin_addr.s_addr = inet_addr("127.0.0.1")
        var size = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &a) { p in
            p.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.bind(s, $0, size) == 0 && getsockname(s, $0, &size) == 0 }
        }
        return Int(UInt16(bigEndian: a.sin_port))
    }

    /// Local sharing with the real helper, over the real connection, as the app asks for it. It only
    /// listens on this Mac itself, so macOS has nothing to ask.
    func testLocalSharing() async throws {
        let pass = "Correct-Horse-Battery!"
        let photos = root.appendingPathComponent("src/Photos")
        try FileManager.default.createDirectory(at: photos, withIntermediateDirectories: true)
        try Data("a day at the sea".utf8).write(to: photos.appendingPathComponent("sea.txt"))
        let v = try await cli.json(InitReply.self, ["init", "--backend", "local:\(root.appendingPathComponent("drive").path)",
                                                    "--blob-size", "1MiB", "--kdf-memory-mib", "8",
                                                    "--save-kit", root.appendingPathComponent("kit.txt").path],
                                   secrets: ["NEW_PASSPHRASE": pass]).vaultId
        try await cli.check(["put", photos.path, "-y"], vault: v, secrets: ["PASSPHRASE": pass])

        let (daemon, log) = try startDaemon(secrets: ["PASSPHRASE": pass], vault: v)
        let ctl = try await unlocked(log)
        func ask(_ a: SharingAsk) async throws -> SharingState { try await ctl.send(.sharing(a), as: SharingState.self) }
        func status() async throws -> SharingSummary? { try await ctl.send(.status, as: MountStatus.self).sharing }

        // As it comes: off, with nothing in it, and only for devices that are allowed.
        var s = try await ask(.state)
        XCTAssertFalse(s.on)
        XCTAssertEqual(s.shares, [])
        XCTAssertEqual(s.port, 8443)
        XCTAssertEqual(s.aclMode, .allowlist)
        XCTAssertEqual(s.lockBehavior, .resetOff)
        XCTAssertEqual(s.idleAutoOffMinutes, 60)
        XCTAssertNil(s.notice)
        await XCTAssertThrows("nothing is shared") { _ = try await ask(.turn(true)) }

        let port = Self.freePort()
        s = try await ask(.set(SharingChange(port: port, bindInterfaces: ["lo0"])))
        XCTAssertEqual(s.port, port)
        let secret = ShareNames.newPassword()
        await XCTAssertThrows("a folder that is not there") {
            _ = try await ask(.share(ShareDraft(slug: "x", rootPath: "/Nowhere", username: "x", password: secret)))
        }
        s = try await ask(.share(ShareDraft(slug: "photos", rootPath: "/Photos", username: "sam", password: secret)))
        XCTAssertEqual(s.shares.map(\.slug), ["photos"])
        let share = s.shares[0]
        XCTAssertTrue(share.enabled)
        let kept = try await ctl.sharePassword(share.id)
        XCTAssertEqual(kept, secret)

        s = try await ask(.turn(true))
        XCTAssertTrue(s.on)
        let url = try XCTUnwrap(s.ways(to: share).first { $0.url.contains("127.0.0.1") }?.url)
        XCTAssertEqual(url, "https://127.0.0.1:\(port)/photos/")
        let print = try XCTUnwrap(s.certificate?.fingerprint)

        // Nobody allowed this device yet. It is turned away before it gets a certificate.
        let stranger = TestDevice(user: "sam", password: secret)
        let away = await stranger.ask("GET", url)
        XCTAssertTrue(away.failed)
        XCTAssertNil(stranger.fingerprint)
        stranger.end()
        var devices = try await ctl.send(.sharing(.devices(DeviceQuery(expandIp: "127.0.0.1"))), as: ShareDevices.self)
        XCTAssertEqual(devices.items.map(\.standing), [.waiting])
        XCTAssertEqual(devices.items[0].network, .loopback)
        XCTAssertEqual(devices.items[0].events?.first?.outcome, .notAllowed)
        var sum = try await status()
        XCTAssertEqual(sum?.waiting, 1)
        XCTAssertEqual(sum?.shares, 1)

        s = try await ask(.allow("127.0.0.1"))
        XCTAssertEqual(s.allowlist, ["127.0.0.1"])
        let wrong = TestDevice(user: "sam", password: "wrong-password", expect: print)
        let refused = await wrong.ask("GET", url)
        XCTAssertEqual(refused.status, 401)
        wrong.end()

        let sam = TestDevice(user: "sam", password: secret, expect: print)
        let put = await sam.ask("PUT", url + "new.txt", body: Data("x".utf8))
        XCTAssertEqual(put.status, 403, "it can only be read")
        let file = await sam.ask("GET", url + "sea.txt")
        XCTAssertEqual(file.status, 200)
        XCTAssertEqual(file.text, "a day at the sea")
        XCTAssertEqual(sam.fingerprint, print)
        let list = await sam.ask("PROPFIND", url, headers: ["Depth": "1"])
        XCTAssertEqual(list.status, 207)
        XCTAssertTrue(list.text.contains("sea.txt"))
        devices = try await ctl.send(.sharing(.devices(DeviceQuery())), as: ShareDevices.self)
        XCTAssertEqual(devices.items.map(\.standing), [.connected])
        XCTAssertEqual(devices.activeClients, 1)
        sum = try await status()
        XCTAssertEqual(sum?.clients, 1)
        XCTAssertEqual(sum?.waiting, 0)

        // A device that only has TLS 1.2 comes in while the person allows it, and not a moment longer.
        XCTAssertEqual(s.allowTls12, false)
        let old = TestDevice(user: "sam", password: secret, expect: print, tls12: true)
        let refusedOld = await old.ask("GET", url + "sea.txt")
        XCTAssertTrue(refusedOld.failed)
        devices = try await ctl.send(.sharing(.devices(DeviceQuery(expandIp: "127.0.0.1"))), as: ShareDevices.self)
        XCTAssertEqual(devices.items[0].events?.first?.outcome, .oldTls)
        s = try await ask(.set(SharingChange(allowTls12: true)))
        XCTAssertEqual(s.allowTls12, true)
        let letIn = await old.ask("GET", url + "sea.txt")
        XCTAssertEqual(letIn.text, "a day at the sea")
        XCTAssertEqual(old.fingerprint, print)
        s = try await ask(.set(SharingChange(allowTls12: false)))
        let outAgain = await old.ask("GET", url + "sea.txt")
        XCTAssertTrue(outAgain.failed)
        old.end()
        let newer = await sam.ask("GET", url + "sea.txt")
        XCTAssertEqual(newer.status, 200)

        // With writing allowed, a file from there is one more change that waits for its upload.
        s = try await ask(.share(ShareDraft(id: share.id, slug: "photos", rootPath: "/Photos", mode: .readWrite, username: "sam")))
        let still = try await ctl.sharePassword(share.id)
        XCTAssertEqual(still, secret)
        let written = await sam.ask("PUT", url + "new.txt", body: Data("from the phone".utf8))
        XCTAssertEqual(written.status, 201)
        let staged = try await ctl.send(.status, as: MountStatus.self).stagedItems
        XCTAssertEqual(staged, 1)

        // Before the Mac sleeps the app blocks until everybody is off.
        XCTAssertTrue(ctl.sendNow(.sharing(.sleep), within: 8))
        let asleep = await sam.ask("GET", url + "sea.txt")
        XCTAssertTrue(asleep.failed)
        try await ctl.send(.sharing(.awake))
        s = try await ask(.state)
        XCTAssertFalse(s.on)
        XCTAssertNotNil(s.notice)

        // And locking ends it.
        s = try await ask(.set(SharingChange(lockBehavior: .stayOn)))
        s = try await ask(.turn(true))
        XCTAssertNil(s.notice)
        let again = await sam.ask("GET", url + "sea.txt")
        XCTAssertEqual(again.status, 200)
        daemon.closeStdin()
        for _ in 0..<150 where daemon.isRunning { try await Task.sleep(nanoseconds: 100_000_000) }
        XCTAssertFalse(daemon.isRunning)
        let locked = await sam.ask("GET", url + "sea.txt")
        XCTAssertTrue(locked.failed)

        // It comes back with the vault, for the same devices and with the same password.
        let (_, second) = try startDaemon(secrets: ["PASSPHRASE": pass], vault: v)
        let after = try await unlocked(second).send(.sharing(.state), as: SharingState.self)
        XCTAssertTrue(after.on)
        XCTAssertEqual(after.certificate?.fingerprint, print)
        let back = await sam.ask("GET", url + "new.txt")
        XCTAssertEqual(back.text, "from the phone")
        sam.end()
    }

    private func unlocked(_ log: EventLog) async throws -> ControlClient {
        while true {
            if case let .mounted(_, socketPath, _) = try await log.next() { return ControlClient(socketPath: socketPath) }
        }
    }

    private func XCTAssertThrows(_ why: String, line: UInt = #line, _ f: () async throws -> Void) async {
        do {
            try await f()
            XCTFail("did not fail: \(why)", line: line)
        } catch {}
    }
}
