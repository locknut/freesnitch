import Foundation

/// Which VPN tunnels carry this Mac's traffic, decided from what macOS routes
/// by, never from a VPN client's own status: a client can report "connected"
/// in a mode that opens no tunnel at all. Services are identified by service
/// id, never by interface number, which changes on every connection.
///
/// A service counts as connected when its tunnel interface is up with a
/// routable address and the kernel routes every IPv4 probe address, and every
/// routed IPv6 one, through it. Several unrelated probes are used so that a
/// split tunnel that happens to route one of them doesn't count.
public struct TunnelService: Equatable, Hashable, Sendable, Codable, Identifiable {
    public let id: String
    public let name: String?

    public init(id: String, name: String?) {
        self.id = id
        self.name = name
    }

    public var displayName: String {
        guard let name = name?.trimmingCharacters(in: .whitespacesAndNewlines), !name.isEmpty else { return id }
        return name
    }
}

public struct TunnelReading: Equatable, Sendable {
    /// Every tunnel service present, connected or not, sorted by id.
    public var services: [TunnelService]
    /// Includes `TunnelStatus.unlistedTunnelID` when a tunnel without a
    /// service owns the default route.
    public var connected: Set<String>
    public var failure: String?

    public init(services: [TunnelService], connected: Set<String>, failure: String? = nil) {
        self.services = services
        self.connected = connected
        self.failure = failure
    }

    public var anyConnected: Bool { !connected.isEmpty }
}

public struct TunnelInterfaceState: Equatable, Sendable {
    public let isUp: Bool
    public let addresses: [String]

    public init(isUp: Bool, addresses: [String]) {
        self.isUp = isUp
        self.addresses = addresses
    }
}

/// Everything one evaluation reads, so tests can build it from captured
/// machine state.
public struct TunnelEnvironment {
    public var store: [String: Any]
    public var interfaces: [String: TunnelInterfaceState]
    /// The interface the kernel would send each IPv4 probe through; nil for
    /// a probe with no route.
    public var ipv4ProbeRoutes: [String?]
    /// All nil means no IPv6 route at all, which is fine: then nothing can go
    /// around a tunnel over IPv6.
    public var ipv6ProbeRoutes: [String?]
    public var readFailure: String?

    public init(store: [String: Any], interfaces: [String: TunnelInterfaceState],
                ipv4ProbeRoutes: [String?], ipv6ProbeRoutes: [String?], readFailure: String? = nil) {
        self.store = store
        self.interfaces = interfaces
        self.ipv4ProbeRoutes = ipv4ProbeRoutes
        self.ipv6ProbeRoutes = ipv6ProbeRoutes
        self.readFailure = readFailure
    }
}

/// A route lookup sends nothing; the addresses only have to be public,
/// unrelated to each other, and outside any range a VPN deliberately excludes.
public struct TunnelProbe: Equatable, Hashable, Sendable, Codable {
    public let ipv4: [String]
    public let ipv6: [String]

    public init(ipv4: [String], ipv6: [String]) {
        precondition(!ipv4.isEmpty, "at least one IPv4 probe is needed")
        self.ipv4 = ipv4
        self.ipv6 = ipv6
    }

    public static let standard = TunnelProbe(
        ipv4: ["1.1.1.1", "8.8.8.8", "208.67.222.222"],
        ipv6: ["2606:4700:4700::1111", "2001:4860:4860::8888"])

    public static let maximumPerFamily = 8

    public var addresses: [String] { ipv4 + ipv6 }

    public struct InvalidAddresses: Error, Equatable, LocalizedError {
        public let reason: String
        public var errorDescription: String? { reason }
    }

    /// Throws with the first problem, so nothing is half applied.
    public init(addresses: [String]) throws {
        var v4: [String] = []
        var v6: [String] = []
        for raw in addresses {
            let text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !text.isEmpty else { continue }
            switch Self.parse(text) {
            case .v4(let canonical):
                if !v4.contains(canonical) { v4.append(canonical) }
            case .v6(let canonical):
                if !v6.contains(canonical) { v6.append(canonical) }
            case .rejected(let reason):
                throw InvalidAddresses(reason: "\(text): \(reason)")
            }
        }
        guard !v4.isEmpty else {
            throw InvalidAddresses(reason: "at least one IPv4 address is needed")
        }
        guard v4.count <= Self.maximumPerFamily, v6.count <= Self.maximumPerFamily else {
            throw InvalidAddresses(reason: "at most \(Self.maximumPerFamily) IPv4 and \(Self.maximumPerFamily) IPv6 addresses")
        }
        self.init(ipv4: v4, ipv6: v6)
    }

    public static func split(_ text: String) -> [String] {
        text.components(separatedBy: CharacterSet(charactersIn: ", \n\t;")).filter { !$0.isEmpty }
    }

    enum Parsed: Equatable { case v4(String), v6(String), rejected(String) }

    /// A probe has to be routed like ordinary internet traffic, so private,
    /// shared (CGNAT), loopback, link-local, multicast and reserved addresses
    /// are refused: a VPN routes those for its own reasons.
    static func parse(_ text: String) -> Parsed {
        var v4 = in_addr()
        if text.withCString({ inet_pton(AF_INET, $0, &v4) }) == 1 {
            let value = UInt32(bigEndian: v4.s_addr)
            let a = value >> 24, b = (value >> 16) & 0xff
            let refused =
                a == 0 || a == 10 || a == 127 || a >= 224 ||
                (a == 100 && (64...127).contains(b)) ||
                (a == 169 && b == 254) ||
                (a == 172 && (16...31).contains(b)) ||
                (a == 192 && b == 168) ||
                (a == 192 && b == 0 && ((value >> 8) & 0xff) == 0) ||
                (a == 198 && (b == 18 || b == 19))
            if refused { return .rejected("not a public address") }
            var buffer = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            inet_ntop(AF_INET, &v4, &buffer, socklen_t(INET_ADDRSTRLEN))
            return .v4(String(cString: buffer))
        }
        var v6 = in6_addr()
        if text.withCString({ inet_pton(AF_INET6, $0, &v6) }) == 1 {
            let bytes = withUnsafeBytes(of: &v6) { Array($0) }
            // Only global unicast (2000::/3), which leaves out ::, ::1,
            // link-local, unique-local, multicast and IPv4-mapped addresses.
            guard bytes[0] & 0xe0 == 0x20 else { return .rejected("not a public address") }
            var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            inet_ntop(AF_INET6, &v6, &buffer, socklen_t(INET6_ADDRSTRLEN))
            return .v6(String(cString: buffer))
        }
        return .rejected("not an IP address")
    }
}

public enum TunnelStatus {
    public static let storePatterns = [
        "State:/Network/Service/[^/]+/IPv4",
        "State:/Network/Service/[^/]+/IPv6",
        "State:/Network/Service/[^/]+/VPN",
        "Setup:/Network/Service/[^/]+",
    ]
    public static let globalPatterns = ["State:/Network/Global/IPv4", "State:/Network/Global/IPv6"]

    /// A tunnel interface that owns the default route but belongs to no
    /// service (one a command-line tool set up); counts for "any VPN" only.
    /// Not a valid dynamic store service id, so no service can be confused
    /// with it.
    public static let unlistedTunnelID = "<unlisted tunnel>"

    public static let tunnelInterfacePrefixes = ["utun", "ipsec", "ppp"]

    public static func tunnelServices(in store: [String: Any]) -> [(service: TunnelService, interface: String?)] {
        var ids = Set<String>()
        for key in store.keys {
            guard let (id, suffix) = serviceKey(key) else { continue }
            switch suffix {
            case "VPN": ids.insert(id)
            case "IPv4", "IPv6":
                // macOS keeps link-local-only system tunnels (Continuity,
                // iCloud services) as services too; a VPN has a routable
                // address or a VPN entry.
                if let name = interfaceName(store[key]), isTunnelInterface(name),
                   let addresses = (store[key] as? [String: Any])?["Addresses"] as? [String],
                   addresses.contains(where: isRoutable) { ids.insert(id) }
            default: break
            }
        }
        return ids.sorted().map { id in
            let base = "State:/Network/Service/\(id)"
            let setup = store["Setup:/Network/Service/\(id)"] as? [String: Any]
            let interface = interfaceName(store["\(base)/IPv4"]) ?? interfaceName(store["\(base)/IPv6"])
            return (TunnelService(id: id, name: setup?["UserDefinedName"] as? String), interface)
        }
    }

    public static func isTunnelInterface(_ name: String) -> Bool {
        tunnelInterfacePrefixes.contains { prefix in
            name.hasPrefix(prefix) && name.count > prefix.count && name.dropFirst(prefix.count).allSatisfy(\.isNumber)
        }
    }

    public static func evaluate(_ env: TunnelEnvironment) -> TunnelReading {
        let found = tunnelServices(in: env.store)
        let services = found.map(\.service)
        if let failure = env.readFailure {
            return TunnelReading(services: services, connected: [], failure: failure)
        }
        var connected = Set<String>()
        for (service, interface) in found {
            if let interface, ownsDefaultRoute(interface, env) { connected.insert(service.id) }
        }
        let named = Set(found.compactMap(\.interface))
        let unlisted = env.interfaces.keys.contains { name in
            isTunnelInterface(name) && !named.contains(name) && ownsDefaultRoute(name, env)
        }
        if unlisted { connected.insert(unlistedTunnelID) }
        return TunnelReading(services: services, connected: connected)
    }

    private static func ownsDefaultRoute(_ interface: String, _ env: TunnelEnvironment) -> Bool {
        guard let state = env.interfaces[interface], state.isUp,
              state.addresses.contains(where: isRoutable),
              !env.ipv4ProbeRoutes.isEmpty,
              env.ipv4ProbeRoutes.allSatisfy({ $0 == interface }) else { return false }
        return env.ipv6ProbeRoutes.allSatisfy { $0 == nil || $0 == interface }
    }

    public static func isRoutable(_ address: String) -> Bool {
        let bare = address.split(separator: "%", maxSplits: 1).first.map(String.init) ?? address
        guard let bytes = CIDR.bytes(bare) else { return false }
        if bytes.count == 4 { return bytes[0] != 127 && bytes[0] != 0 && !(bytes[0] == 169 && bytes[1] == 254) }
        let linkLocal = bytes[0] == 0xFE && (bytes[1] & 0xC0) == 0x80
        let loopbackOrUnspecified = bytes.dropLast().allSatisfy { $0 == 0 } && (bytes.last == 1 || bytes.last == 0)
        return !linkLocal && !loopbackOrUnspecified
    }

    private static func serviceKey(_ key: String) -> (String, String)? {
        let prefix = "State:/Network/Service/"
        guard key.hasPrefix(prefix) else { return nil }
        let parts = key.dropFirst(prefix.count).split(separator: "/")
        guard parts.count == 2 else { return nil }
        return (String(parts[0]), String(parts[1]))
    }

    private static func interfaceName(_ value: Any?) -> String? {
        guard let entry = value as? [String: Any],
              let name = entry["InterfaceName"] as? String, !name.isEmpty else { return nil }
        return name
    }
}

/// Asymmetric on purpose: a service leaves the set on the first reading
/// without it, because traffic is already going around it; it joins only
/// after `upHold` seconds across `upReadings` readings, because tunnels
/// publish their route shortly before they are usable, and flap while
/// reconnecting.
///
/// A failed read keeps the set for at most `failureGrace` seconds, then means
/// "nothing connected": a stuck "connected" is the worse failure for a
/// profile meant to tighten when the tunnel goes.
///
/// Times are monotonic seconds (system uptime), so a clock change can't end
/// a hold early.
public struct TunnelSetDebouncer: Sendable {
    public let upHold: TimeInterval
    public let upReadings: Int
    public let failureGrace: TimeInterval
    public let failureRetry: TimeInterval

    public private(set) var connected: Set<String> = []
    private var pending: [String: (since: TimeInterval, readings: Int)] = [:]
    private var failingSince: TimeInterval?
    private var lastFailureAt: TimeInterval?

    public init(upHold: TimeInterval = 3, upReadings: Int = 2,
                failureGrace: TimeInterval = 2, failureRetry: TimeInterval = 0.5) {
        precondition(upHold >= 0 && upReadings >= 1 && failureGrace >= 0 && failureRetry > 0)
        self.upHold = upHold
        self.upReadings = upReadings
        self.failureGrace = failureGrace
        self.failureRetry = failureRetry
    }

    /// Returns the new set when it changed.
    public mutating func observe(_ reading: TunnelReading, at now: TimeInterval) -> Set<String>? {
        let before = connected
        if reading.failure != nil {
            let since = failingSince ?? now
            failingSince = since
            lastFailureAt = now
            pending.removeAll()
            if now - since >= failureGrace { connected = [] }
            return connected == before ? nil : connected
        }
        failingSince = nil
        lastFailureAt = nil
        let seen = reading.connected
        connected.formIntersection(seen)
        pending = pending.filter { seen.contains($0.key) }
        for id in seen where !connected.contains(id) {
            var entry = pending[id] ?? (now, 0)
            entry.readings += 1
            if entry.readings >= upReadings, now - entry.since >= upHold {
                connected.insert(id)
                pending[id] = nil
            } else {
                pending[id] = entry
            }
        }
        return connected == before ? nil : connected
    }

    public var nextDeadline: TimeInterval? {
        var deadlines = pending.values.map { $0.since + upHold }
        // Retried quickly only inside the grace; a read that keeps failing is
        // left to the monitor's slow poll, so it is not retried in a loop.
        if let lastFailureAt, let failingSince, lastFailureAt - failingSince < failureGrace {
            deadlines.append(lastFailureAt + failureRetry)
        }
        return deadlines.min()
    }

    public var isUnsettled: Bool {
        guard pending.isEmpty else { return true }
        guard let failingSince, let lastFailureAt else { return false }
        return lastFailureAt - failingSince < failureGrace
    }

    public mutating func reset() {
        connected = []
        pending.removeAll()
        failingSince = nil
        lastFailureAt = nil
    }
}

public enum CIDR {
    static func bytes(_ literal: String) -> [UInt8]? {
        var v4 = in_addr()
        if literal.withCString({ inet_pton(AF_INET, $0, &v4) }) == 1 {
            return withUnsafeBytes(of: &v4) { Array($0) }
        }
        var v6 = in6_addr()
        if literal.withCString({ inet_pton(AF_INET6, $0, &v6) }) == 1 {
            return withUnsafeBytes(of: &v6) { Array($0) }
        }
        return nil
    }
}
