import Foundation

public enum TunnelProbeSource: String, Codable, Sendable {
    case standard
    case custom
    /// Set by MDM (`VPNProbeAddresses`); the user's own are kept but unused.
    case managed
}

public struct TunnelProbeStatus: Codable, Equatable, Sendable {
    public var addresses: [String]
    public var source: TunnelProbeSource
    public var defaults: [String]

    public init(addresses: [String], source: TunnelProbeSource, defaults: [String] = TunnelProbe.standard.addresses) {
        self.addresses = addresses
        self.source = source
        self.defaults = defaults
    }

    public static func resolve(managed: TunnelProbe?, custom: TunnelProbe?) -> (TunnelProbe, TunnelProbeStatus) {
        if let managed { return (managed, TunnelProbeStatus(addresses: managed.addresses, source: .managed)) }
        if let custom { return (custom, TunnelProbeStatus(addresses: custom.addresses, source: .custom)) }
        return (.standard, TunnelProbeStatus(addresses: TunnelProbe.standard.addresses, source: .standard))
    }
}

public enum TunnelProbeSettings {
    public static let settingKey = "tunnel_probe_addresses"

    /// A stored value that no longer validates counts as unset, so a bad write
    /// can never stop VPN detection.
    public static func stored(in store: RuleStore) -> TunnelProbe? {
        guard let text = store.getSetting(settingKey), !text.isEmpty,
              let data = text.data(using: .utf8),
              let list = try? JSONDecoder().decode([String].self, from: data) else { return nil }
        return try? TunnelProbe(addresses: list)
    }

    public static func storedValueIsInvalid(in store: RuleStore) -> Bool {
        guard let text = store.getSetting(settingKey), !text.isEmpty else { return false }
        return stored(in: store) == nil
    }

    @discardableResult
    public static func save(_ addresses: [String]?, in store: RuleStore) throws -> TunnelProbe? {
        guard let addresses else {
            try store.setSetting(settingKey, "")
            return nil
        }
        let probe = try TunnelProbe(addresses: addresses)
        let data = try JSONEncoder().encode(probe.addresses)
        try store.setSetting(settingKey, String(decoding: data, as: UTF8.self))
        return probe
    }
}
