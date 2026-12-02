import CryptoKit
import Foundation

/// Settings an organization delivers through MDM, in the app's own preference
/// domain (`io.isaaclins.freesnitch`), which a configuration profile with a
/// `com.apple.ManagedClient.preferences` or custom-settings payload writes to
/// `/Library/Managed Preferences/io.isaaclins.freesnitch.plist`.
///
/// Managed values take precedence over the user's: managed VPN triggers
/// replace the stored ones, managed rules sit above every user rule, and with
/// `LockSettings` the user cannot change or remove what MDM set. Nothing here
/// applies without the file; FreeSnitch behaves as before.
public struct ManagedPreferences: Equatable, Sendable {
    public static let domain = AppConstants.bundleIdGUI
    public static let defaultPath = "/Library/Managed Preferences/\(domain).plist"
    /// Group every managed rule carries, so the rule list can show it.
    public static let ruleGroupName = "Managed by your organization"
    /// Above every user rule (default 100) and below nothing else.
    public static let rulePriority = 950

    public struct ManagedProfile: Equatable, Sendable {
        public let name: String
        public let mode: AppMode?
    }

    public struct Binding: Equatable, Sendable {
        public let gatewayMAC: String
        public let profile: String
    }

    /// Nil when MDM does not manage triggers; then the user's own apply.
    public var tunnelTriggers: [TunnelTrigger]?
    public var profiles: [ManagedProfile]
    /// Nil when the key is absent: then rules MDM added earlier are removed.
    public var rules: [Rule]
    public var bindings: [Binding]
    public var lockSettings: Bool
    /// The helper delivers policy to the extension itself (see
    /// ExtensionPolicyPusher), so fail-closed fleets get a policy before any
    /// user logs in. Implied by any VPN trigger.
    public var helperDeliversPolicy: Bool
    /// `VPNProbeAddresses`: the addresses whose routes decide whether a VPN
    /// owns the default route. Nil when MDM does not set them.
    public var tunnelProbe: TunnelProbe? = nil
    /// `Enforcement`: pf and the DNS proxy kept on (true) or off (false).
    /// Nil when MDM leaves the switch to the user.
    public var enforcement: Bool? = nil
    /// `PurgeUnmanagedProfiles`: every profile MDM does not name is deleted
    /// each time the managed settings are applied (except `default`, which
    /// cannot be deleted), with its rules and blocklist choices.
    public var purgeUnmanagedProfiles = false
    /// `PurgeUnmanagedRules`: every rule MDM did not set is deleted each time
    /// the managed settings are applied, in every profile and in Always.
    public var purgeUnmanagedRules = false
    /// `PurgeUnmanagedRulesInLockedProfiles`: the same, but only in the
    /// profiles `LockRulesInProfiles` lists, so the user's rules elsewhere stay.
    public var purgeUnmanagedRulesInLockedProfiles = false
    /// `PurgeUnmanagedBlocklists`: each time the managed settings are applied,
    /// every blocklist the user added is deleted and no profile uses a
    /// built-in one.
    public var purgeUnmanagedBlocklists = false
    /// `DisableUninstall`: the app offers no way to uninstall FreeSnitch.
    public var disableUninstall = false
    /// `LockRulesInProfiles`: the profiles (Always included) where nobody can
    /// add, change or remove a rule; only MDM's own rules are there.
    public var lockedRuleProfiles: [String] = []
    /// `LockProfileList`: nobody can add, rename or delete a profile.
    public var lockProfileList = false

    public static let none = ManagedPreferences(tunnelTriggers: nil, profiles: [], rules: [], bindings: [],
                                                lockSettings: false, helperDeliversPolicy: false)

    public enum ParseError: Error, Equatable, LocalizedError {
        case unreadable(String)
        case invalid(key: String, reason: String)

        public var errorDescription: String? {
            switch self {
            case .unreadable(let detail): return "managed preferences could not be read: \(detail)"
            case .invalid(let key, let reason): return "managed preference \(key) is invalid: \(reason)"
            }
        }
    }

    /// Reads the managed file. Nil when there is none (not managed). A file
    /// that exists but cannot be parsed throws, and the caller keeps what it
    /// applied last: a broken profile must not silently drop managed rules.
    public static func read(path: String = defaultPath) throws -> ManagedPreferences? {
        guard FileManager.default.fileExists(atPath: path) else { return nil }
        let data: Data
        do { data = try Data(contentsOf: URL(fileURLWithPath: path)) } catch {
            throw ParseError.unreadable(error.localizedDescription)
        }
        let plist: Any
        do { plist = try PropertyListSerialization.propertyList(from: data, format: nil) } catch {
            throw ParseError.unreadable(error.localizedDescription)
        }
        guard let dict = plist as? [String: Any] else { throw ParseError.unreadable("not a dictionary") }
        return try parse(dict)
    }

    /// Whether MDM turns the app's uninstall off. Read straight from the
    /// managed file, so it holds while the helper is not running; any value
    /// other than true, or no file, leaves uninstall available.
    public static func uninstallIsDisabled(path: String = defaultPath) -> Bool {
        guard let dict = NSDictionary(contentsOfFile: path) as? [String: Any] else { return false }
        return (dict["DisableUninstall"] as? Bool) == true
    }

    /// All or nothing: one invalid entry refuses the whole set, so a typo can
    /// never apply half of an organization's rules.
    public static func parse(_ dict: [String: Any]) throws -> ManagedPreferences {
        var result = ManagedPreferences.none
        func flag(_ key: String) throws -> Bool {
            guard let raw = dict[key] else { return false }
            guard let value = raw as? Bool else { throw ParseError.invalid(key: key, reason: "not a boolean") }
            return value
        }
        // Wrong-typed booleans are errors like every other key: read as
        // false, a <string>true</string> would quietly drop a lock.
        result.lockSettings = try flag("LockSettings")

        if let raw = dict["VPNTriggers"] {
            guard let list = raw as? [Any] else { throw ParseError.invalid(key: "VPNTriggers", reason: "not an array") }
            var seen = Set<String>()
            result.tunnelTriggers = try list.enumerated().map { index, item in
                let key = "VPNTriggers[\(index)]"
                guard let entry = item as? [String: Any],
                      let profile = (entry["Profile"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
                      !profile.isEmpty else {
                    throw ParseError.invalid(key: key, reason: "needs a Profile")
                }
                let whenConnected: Bool
                switch (entry["When"] as? String)?.lowercased() {
                case "connected": whenConnected = true
                case "disconnected", "not connected": whenConnected = false
                default: throw ParseError.invalid(key: key, reason: "When must be connected or disconnected")
                }
                var service: String?
                if let raw = entry["Service"] {
                    guard let text = raw as? String else { throw ParseError.invalid(key: key, reason: "Service is not text") }
                    service = text.trimmingCharacters(in: .whitespacesAndNewlines)
                }
                let trigger = TunnelTrigger(service: service, whenConnected: whenConnected, profile: profile)
                guard seen.insert(trigger.id).inserted else {
                    throw ParseError.invalid(key: key, reason: "another trigger already has this condition")
                }
                return trigger
            }
        }
        result.helperDeliversPolicy = try flag("HelperDeliversPolicy")
        if let raw = dict["Enforcement"] {
            guard let value = raw as? Bool else { throw ParseError.invalid(key: "Enforcement", reason: "not a boolean") }
            result.enforcement = value
        }

        result.purgeUnmanagedProfiles = try flag("PurgeUnmanagedProfiles")
        result.purgeUnmanagedRules = try flag("PurgeUnmanagedRules")
        result.purgeUnmanagedRulesInLockedProfiles = try flag("PurgeUnmanagedRulesInLockedProfiles")
        result.purgeUnmanagedBlocklists = try flag("PurgeUnmanagedBlocklists")
        result.disableUninstall = try flag("DisableUninstall")
        result.lockProfileList = try flag("LockProfileList")
        if let raw = dict["LockRulesInProfiles"] {
            guard let list = raw as? [Any] else {
                throw ParseError.invalid(key: "LockRulesInProfiles", reason: "not an array")
            }
            result.lockedRuleProfiles = try list.enumerated().map { index, item in
                guard let text = (item as? String)?.trimmingCharacters(in: .whitespacesAndNewlines), !text.isEmpty else {
                    throw ParseError.invalid(key: "LockRulesInProfiles[\(index)]", reason: "needs a profile name")
                }
                return text.caseInsensitiveCompare(Profile.alwaysName) == .orderedSame ? Profile.alwaysName : text
            }
        }

        if let raw = dict["VPNProbeAddresses"] {
            guard let list = raw as? [Any] else {
                throw ParseError.invalid(key: "VPNProbeAddresses", reason: "not an array")
            }
            let addresses = try list.enumerated().map { index, item -> String in
                guard let text = item as? String else {
                    throw ParseError.invalid(key: "VPNProbeAddresses[\(index)]", reason: "not text")
                }
                return text
            }
            do { result.tunnelProbe = try TunnelProbe(addresses: addresses) } catch {
                throw ParseError.invalid(key: "VPNProbeAddresses", reason: error.localizedDescription)
            }
        }

        if let raw = dict["Profiles"] {
            guard let list = raw as? [Any] else { throw ParseError.invalid(key: "Profiles", reason: "not an array") }
            result.profiles = try list.enumerated().map { index, item in
                guard let entry = item as? [String: Any], let rawName = entry["Name"] as? String else {
                    throw ParseError.invalid(key: "Profiles[\(index)]", reason: "needs a Name")
                }
                let name: String
                do { name = try ProfileNameValidator.normalized(rawName) } catch {
                    throw ParseError.invalid(key: "Profiles[\(index)]", reason: error.localizedDescription)
                }
                guard name.caseInsensitiveCompare(Profile.alwaysName) != .orderedSame else {
                    throw ParseError.invalid(key: "Profiles[\(index)]", reason: "Always is not a profile one can create")
                }
                var mode: AppMode?
                if let rawMode = entry["Mode"] {
                    guard let text = rawMode as? String, let parsed = AppMode(rawValue: text) else {
                        throw ParseError.invalid(key: "Profiles[\(index)].Mode", reason: "use alert, silentAllow or silentDeny")
                    }
                    mode = parsed
                }
                return ManagedProfile(name: name, mode: mode)
            }
        }

        if let raw = dict["Rules"] {
            guard let list = raw as? [Any] else { throw ParseError.invalid(key: "Rules", reason: "not an array") }
            result.rules = try list.enumerated().map { index, item in
                guard let entry = item as? [String: Any] else {
                    throw ParseError.invalid(key: "Rules[\(index)]", reason: "not a dictionary")
                }
                let action: RuleAction
                switch (entry["Action"] as? String)?.lowercased() ?? "allow" {
                case "allow": action = .allow
                case "deny": action = .deny
                default: throw ParseError.invalid(key: "Rules[\(index)].Action", reason: "use allow or deny")
                }
                let profile = (entry["Profile"] as? String).map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                    .flatMap { $0.isEmpty ? nil : $0 } ?? Profile.alwaysName
                do {
                    var rule = try ConfigurationRuleEntry.rule(from: entry, action: action, priority: rulePriority,
                                                               groupName: ruleGroupName, notesPrefix: ruleGroupName,
                                                               profile: profile)
                    rule.id = stableID(for: rule)
                    rule.createdAt = Date(timeIntervalSince1970: 0)
                    return rule
                } catch let error as ConfigurationRuleEntry.EntryError {
                    throw ParseError.invalid(key: "Rules[\(index)]", reason: error.reason)
                }
            }
        }

        if let raw = dict["NetworkBindings"] {
            guard let list = raw as? [Any] else { throw ParseError.invalid(key: "NetworkBindings", reason: "not an array") }
            result.bindings = try list.enumerated().map { index, item in
                guard let entry = item as? [String: Any],
                      let mac = entry["GatewayMAC"] as? String, let profile = entry["Profile"] as? String else {
                    throw ParseError.invalid(key: "NetworkBindings[\(index)]", reason: "needs GatewayMAC and Profile")
                }
                guard let canonical = GatewayMAC.normalized(mac) else {
                    throw ParseError.invalid(key: "NetworkBindings[\(index)]", reason: "\(mac) is not a MAC address")
                }
                return Binding(gatewayMAC: canonical, profile: profile)
            }
        }
        return result
    }

    /// Every profile these settings name: listed in `Profiles`, or named by a
    /// managed rule, trigger, binding or `LockRulesInProfiles`. Always is not
    /// a profile and is left out.
    public var namedProfiles: [String] {
        var names: [String] = []
        let candidates = profiles.map(\.name) + rules.map(\.profile) + (tunnelTriggers ?? []).map(\.profile)
            + bindings.map(\.profile) + lockedRuleProfiles
        for name in candidates where name.caseInsensitiveCompare(Profile.alwaysName) != .orderedSame
            && !names.contains(where: { $0.caseInsensitiveCompare(name) == .orderedSame }) {
            names.append(name)
        }
        return names
    }

    /// The same entry always gets the same id, so applying the managed set
    /// again changes nothing, and an edited entry replaces the old one.
    static func stableID(for rule: Rule) -> UUID {
        let key = [rule.processBundleId, rule.processTeamId, rule.processPath, rule.remoteHost, rule.remoteIP,
                   rule.remotePort.map(String.init), rule.action.rawValue, rule.profile.lowercased(), rule.notes]
            .map { $0 ?? "" }.joined(separator: "\u{1F}")
        var bytes = Array(SHA256.hash(data: Data(("freesnitch.managed\u{1F}" + key).utf8)).prefix(16))
        bytes[6] = (bytes[6] & 0x0F) | 0x50   // name-based (version 5 layout)
        bytes[8] = (bytes[8] & 0x3F) | 0x80   // RFC 4122 variant
        return UUID(uuid: (bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
                           bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]))
    }
}

/// Applies managed preferences to the helper's store. Pure store work, so the
/// harness drives it against a real database.
public enum ManagedPolicySync {
    /// Settings key holding the ids of rules MDM added, so they can be
    /// replaced or removed later without touching any rule the user made.
    public static let managedRuleIDsKey = "managed_rule_ids"

    public struct Outcome: Equatable {
        public var createdProfiles: [String] = []
        public var addedRules = 0
        public var removedRules = 0
        public var problems: [String] = []
        public var purgedProfiles: [String] = []
        public var purgedRules = 0
        public var purgedBlocklists: [String] = []
        public var deselectedBlocklists = 0
        /// Profiles whose mode MDM changed; the active one's is enforced.
        public var changedModes: [String] = []
        public var policyChanged: Bool {
            addedRules > 0 || removedRules > 0 || !purgedProfiles.isEmpty || purgedRules > 0
                || !purgedBlocklists.isEmpty || deselectedBlocklists > 0 || !changedModes.isEmpty
        }
    }

    public static func managedRuleIDs(in store: RuleStore) -> Set<UUID> {
        guard let raw = store.getSetting(managedRuleIDsKey), let data = raw.data(using: .utf8),
              let ids = try? JSONDecoder().decode([UUID].self, from: data) else { return [] }
        return Set(ids)
    }

    @discardableResult
    public static func apply(_ prefs: ManagedPreferences, to store: RuleStore) throws -> Outcome {
        var outcome = Outcome()
        for profile in prefs.profiles {
            if let existing = store.profile(named: profile.name) {
                if let mode = profile.mode, existing.mode != mode {
                    _ = try store.setProfileMode(name: existing.name, mode: mode)
                    outcome.changedModes.append(existing.name)
                }
            } else {
                _ = try store.createProfile(name: profile.name, mode: profile.mode ?? .alert)
                outcome.createdProfiles.append(profile.name)
            }
        }
        if prefs.purgeUnmanagedProfiles {
            let named = prefs.namedProfiles
            for profile in store.allProfiles() where profile.name != Profile.defaultName
                && !named.contains(where: { $0.caseInsensitiveCompare(profile.name) == .orderedSame }) {
                do {
                    _ = try store.deleteProfile(name: profile.name)
                    outcome.purgedProfiles.append(profile.name)
                } catch {
                    outcome.problems.append("deleting the unmanaged profile \(profile.name): \(error.localizedDescription)")
                }
            }
        }
        for binding in prefs.bindings {
            if store.networkBinding(forGatewayMAC: binding.gatewayMAC)?.profileName == binding.profile { continue }
            do { _ = try store.bindGatewayMAC(binding.gatewayMAC, toProfile: binding.profile) } catch {
                outcome.problems.append("binding \(binding.gatewayMAC) to \(binding.profile): \(error.localizedDescription)")
            }
        }
        // A rule for a profile that does not exist would never apply; say so
        // rather than store it. Profile names match without regard to case,
        // as everywhere else, and a rule is stored under the profile's own
        // spelling, which is what the active policy selects by.
        let rules: [Rule] = prefs.rules.compactMap { rule in
            var rule = rule
            if rule.profile.caseInsensitiveCompare(Profile.alwaysName) == .orderedSame {
                rule.profile = Profile.alwaysName
            } else if let stored = store.profile(named: rule.profile) {
                rule.profile = stored.name
            } else {
                outcome.problems.append("a managed rule names the profile \(rule.profile), which does not exist")
                return nil
            }
            // The id ignores the profile's case, so it stays the one parsed.
            return rule
        }
        for trigger in prefs.tunnelTriggers ?? [] where store.profile(named: trigger.profile) == nil {
            outcome.problems.append("a VPN trigger names the profile \(trigger.profile), which does not exist")
        }
        let previous = managedRuleIDs(in: store)
        let wanted = Set(rules.map(\.id))
        let stored = try store.allRules()
        let storedByID = Dictionary(stored.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        let missingOrChanged = rules.filter { rule in
            guard let current = storedByID[rule.id] else { return true }
            return current.action != rule.action || current.enabled == false || current.priority != rule.priority
                || current.profile != rule.profile
        }
        let stale = previous.subtracting(wanted).filter { storedByID[$0] != nil }
        if !missingOrChanged.isEmpty || !stale.isEmpty {
            _ = try store.mutatePolicy { draft in
                let replace = Set(missingOrChanged.map(\.id)).union(stale)
                draft.rules.removeAll { replace.contains($0.id) }
                draft.rules.append(contentsOf: missingOrChanged)
            }
            outcome.addedRules = missingOrChanged.count
            outcome.removedRules = stale.count
        }
        if prefs.purgeUnmanagedRules || prefs.purgeUnmanagedRulesInLockedProfiles {
            let inScope: (Rule) -> Bool = { rule in
                prefs.purgeUnmanagedRules || prefs.lockedRuleProfiles.contains {
                    $0.caseInsensitiveCompare(rule.profile) == .orderedSame
                }
            }
            let unmanaged = try store.allRules().filter { !wanted.contains($0.id) && inScope($0) }.map(\.id)
            if !unmanaged.isEmpty {
                let purge = Set(unmanaged)
                _ = try store.mutatePolicy { draft in draft.rules.removeAll { purge.contains($0.id) } }
                outcome.purgedRules = unmanaged.count
            }
        }
        if prefs.purgeUnmanagedBlocklists {
            // The built-in lists come back on every open, so they are only
            // taken out of every profile; the ones the user added are deleted.
            let builtIn = Set(RuleStore.builtInBlocklists.map(\.url))
            for list in store.allBlocklists() where !builtIn.contains(list.url) {
                do {
                    try store.deleteBlocklist(id: list.id)
                    outcome.purgedBlocklists.append(list.name)
                } catch {
                    outcome.problems.append("deleting the unmanaged blocklist \(list.name): \(error.localizedDescription)")
                }
            }
            for profile in store.allProfiles() {
                let selected = (try? store.selectedBlocklistIDs(profileName: profile.name)) ?? []
                guard !selected.isEmpty else { continue }
                do {
                    try store.setProfileBlocklists(profileName: profile.name, blocklistIDs: [])
                    outcome.deselectedBlocklists += selected.count
                } catch {
                    outcome.problems.append("clearing the blocklists of \(profile.name): \(error.localizedDescription)")
                }
            }
        }
        if previous != wanted {
            let data = try JSONEncoder().encode(wanted.sorted { $0.uuidString < $1.uuidString })
            try store.setSetting(managedRuleIDsKey, String(decoding: data, as: UTF8.self))
        }
        return outcome
    }
}
