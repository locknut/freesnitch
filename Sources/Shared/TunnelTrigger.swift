import Foundation

/// "Activate this profile when <a VPN> is <connected | not connected>."
public struct TunnelTrigger: Codable, Equatable, Hashable, Sendable, Identifiable {
    /// Nil for any VPN.
    public var service: String?
    public var whenConnected: Bool
    public var profile: String

    public init(service: String?, whenConnected: Bool, profile: String) {
        self.service = service.flatMap { $0.isEmpty ? nil : $0 }
        self.whenConnected = whenConnected
        self.profile = profile
    }

    /// One trigger per condition, as one gateway selects one profile.
    public var id: String { "\(service ?? "*")|\(whenConnected ? "up" : "down")" }

    public func matches(_ connected: Set<String>) -> Bool {
        let up = service.map { connected.contains($0) } ?? !connected.isEmpty
        return up == whenConnected
    }

    /// Which trigger wins when several match: a named VPN over any VPN, and a
    /// connected condition over a not-connected one, because the more
    /// specific statement is the one the user meant.
    var rank: Int { (whenConnected ? 0 : 2) + (service == nil ? 1 : 0) }

    /// Nil when none matches; gateway bindings decide then.
    public static func winner(_ triggers: [TunnelTrigger], connected: Set<String>) -> TunnelTrigger? {
        triggers.filter { $0.matches(connected) }
            .min { ($0.rank, $0.service ?? "", $0.profile) < ($1.rank, $1.service ?? "", $1.profile) }
    }

    public static let maximumCount = 32
    public static let maximumServiceIDBytes = 255

    public static func validate(_ trigger: TunnelTrigger) throws {
        guard trigger.profile != Profile.alwaysName else {
            throw ProfileValidationError.invalidTunnelTrigger("Always applies in every profile and cannot be activated")
        }
        if let service = trigger.service {
            guard service != TunnelStatus.unlistedTunnelID,
                  service.utf8.count <= maximumServiceIDBytes,
                  !service.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) }) else {
                throw ProfileValidationError.invalidTunnelTrigger("\(service.prefix(64)) is not a VPN service id")
            }
        }
    }

    enum CodingKeys: String, CodingKey { case service, whenConnected, profile }

    /// Decoded through the same normalisation as `init`, so an empty service
    /// from an older or hand-written payload means any VPN.
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.init(service: try c.decodeIfPresent(String.self, forKey: .service),
                  whenConnected: try c.decode(Bool.self, forKey: .whenConnected),
                  profile: try c.decode(String.self, forKey: .profile))
    }
}

/// Some VPN clients' services vanish from the store while down; remembering
/// them lets a trigger still be set for one, by its name.
public enum KnownTunnelServices {
    public static let settingKey = "known_tunnel_services"
    public static let maximumCount = 64

    struct Entry: Codable, Equatable {
        var id: String
        var name: String?
        var lastSeen: Date
    }

    public static func all(in store: RuleStore) -> [TunnelService] {
        entries(in: store).map { TunnelService(id: $0.id, name: $0.name) }
            .sorted { ($0.displayName.lowercased(), $0.id) < ($1.displayName.lowercased(), $1.id) }
    }

    /// `lastSeen` is refreshed at most once a day, so a steady state costs no
    /// writes.
    @discardableResult
    public static func remember(_ services: [TunnelService], in store: RuleStore, at now: Date = Date()) throws -> Bool {
        guard !services.isEmpty else { return false }
        var byID = Dictionary(entries(in: store).map { ($0.id, $0) }, uniquingKeysWith: { a, _ in a })
        var changed = false
        for service in services {
            if var entry = byID[service.id] {
                let name = service.name ?? entry.name
                if name != entry.name || now.timeIntervalSince(entry.lastSeen) > 24 * 60 * 60 {
                    entry.name = name
                    entry.lastSeen = now
                    byID[service.id] = entry
                    changed = true
                }
            } else {
                byID[service.id] = Entry(id: service.id, name: service.name, lastSeen: now)
                changed = true
            }
        }
        guard changed else { return false }
        let kept = byID.values.sorted { $0.lastSeen > $1.lastSeen }.prefix(maximumCount)
        let data = try JSONEncoder().encode(Array(kept))
        try store.setSetting(settingKey, String(decoding: data, as: UTF8.self))
        return true
    }

    static func entries(in store: RuleStore) -> [Entry] {
        guard let raw = store.getSetting(settingKey),
              let list = try? JSONDecoder().decode([Entry].self, from: Data(raw.utf8)) else { return [] }
        return list
    }
}
