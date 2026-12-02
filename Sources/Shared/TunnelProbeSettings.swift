import Foundation

/// Where the VPN probe addresses in force came from.
public enum TunnelProbeSource: String, Codable, Sendable {
    /// `TunnelProbe.standard`: nobody set any.
    case standard
    /// Set on this Mac, from Settings or the CLI.
    case custom
    /// Set by MDM (`VPNProbeAddresses`); the user's own are kept but unused.
    case managed
}

/// The probe addresses in force and where they came from, as the app and CLI
/// show them.
public struct TunnelProbeStatus: Codable, Equatable, Sendable {
    public var addresses: [String]
    public var source: TunnelProbeSource
    /// `TunnelProbe.standard`, for "Use Defaults".
    public var defaults: [String]

    public init(addresses: [String], source: TunnelProbeSource, defaults: [String] = TunnelProbe.standard.addresses) {
        self.addresses = addresses
        self.source = source
        self.defaults = defaults
    }

    /// MDM's addresses over the user's over the standard ones.
    public static func resolve(managed: TunnelProbe?, custom: TunnelProbe?) -> (TunnelProbe, TunnelProbeStatus) {
        if let managed { return (managed, TunnelProbeStatus(addresses: managed.addresses, source: .managed)) }
        if let custom { return (custom, TunnelProbeStatus(addresses: custom.addresses, source: .custom)) }
        return (.standard, TunnelProbeStatus(addresses: TunnelProbe.standard.addresses, source: .standard))
    }
}

/// The user's own probe addresses, kept in the helper's settings.
public enum TunnelProbeSettings {
    public static let settingKey = "tunnel_probe_addresses"

    /// The stored addresses, or nil when none are set. A stored value that no
    /// longer validates is treated as unset, so a bad write can never stop
    /// VPN detection; the caller logs it.
    public static func stored(in store: RuleStore) -> TunnelProbe? {
        guard let text = store.getSetting(settingKey), !text.isEmpty,
              let data = text.data(using: .utf8),
              let list = try? JSONDecoder().decode([String].self, from: data) else { return nil }
        return try? TunnelProbe(addresses: list)
    }

    /// True when something is stored that does not validate.
    public static func storedValueIsInvalid(in store: RuleStore) -> Bool {
        guard let text = store.getSetting(settingKey), !text.isEmpty else { return false }
        return stored(in: store) == nil
    }

    /// Validates and stores the addresses, or clears them with nil (back to
    /// the standard ones). Returns what was stored.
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
