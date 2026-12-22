import Foundation
import Network

/// What kind of network this Mac is on, as far as data use goes.
public struct NetworkState: Equatable, Sendable {
    /// A phone hotspot or another connection macOS marks as expensive.
    public var expensive: Bool
    /// Low Data Mode is on for this network.
    public var constrained: Bool
    public var online: Bool

    public init(expensive: Bool = false, constrained: Bool = false, online: Bool = true) {
        self.expensive = expensive
        self.constrained = constrained
        self.online = online
    }

    /// Big downloads and uploads should wait (unless the user allows them).
    public var metered: Bool { expensive || constrained }

    public var description: String {
        if !online { return "offline" }
        if expensive && constrained { return "a phone hotspot in Low Data Mode" }
        if expensive { return "a phone hotspot or another metered connection" }
        if constrained { return "a network in Low Data Mode" }
        return "an ordinary network"
    }
}

/// Watches the network path and reports every change (on a background queue).
public final class NetworkWatcher: @unchecked Sendable {
    private let monitor = NWPathMonitor()
    private let queue = DispatchQueue(label: "app.locktight.network")
    private let lock = NSLock()
    private var current = NetworkState()
    private let onChange: @Sendable (NetworkState) -> Void

    public init(onChange: @escaping @Sendable (NetworkState) -> Void) {
        self.onChange = onChange
    }

    public var state: NetworkState {
        lock.lock()
        defer { lock.unlock() }
        return current
    }

    public func start() {
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            let s = NetworkState(expensive: path.isExpensive, constrained: path.isConstrained,
                                 online: path.status == .satisfied)
            self.lock.lock()
            let changed = s != self.current
            self.current = s
            self.lock.unlock()
            if changed { self.onChange(s) }
        }
        monitor.start(queue: queue)
    }

    public func stop() {
        monitor.cancel()
    }
}

/// When a Full Check pauses or continues by itself because of the network.
public enum MeteredCheckPolicy {
    public enum Action: Equatable { case none, pause, resume }

    /// - Parameters:
    ///   - checkRunning: a Full Check is running (and not already pausing).
    ///   - waiting: a check was paused (or held back) by this policy and has not continued yet.
    ///   - otherJob: some other job is running, so a check can't start now.
    public static func action(network: NetworkState, allowMetered: Bool, checkRunning: Bool,
                              waiting: Bool, otherJob: Bool) -> Action
    {
        let blocked = network.metered && !allowMetered
        if checkRunning && blocked { return .pause }
        if waiting && !blocked && network.online && !checkRunning && !otherJob { return .resume }
        return .none
    }
}
