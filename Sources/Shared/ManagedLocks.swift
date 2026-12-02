import Foundation

/// What MDM set and the user therefore cannot change, worked out from the
/// managed preferences in force. Only what a profile actually sets is locked:
/// a key it leaves out stays the user's to edit.
///
/// - A managed rule cannot be edited, disabled, moved or removed.
/// - A profile MDM lists, or that a managed rule, trigger or binding names,
///   cannot be renamed or deleted (that would take the managed setting with
///   it). Its mode is locked only when `Profiles` sets `Mode` for it.
/// - A network MDM binds cannot be unbound or bound to another profile.
/// - With `LockRulesInProfiles`, no rule can be added to, changed in or
///   removed from the profiles it lists (Always included).
/// - With `LockProfileList`, no profile can be added, renamed or deleted.
/// - With `DisableUninstall`, the app offers no uninstall.
///
/// The helper enforces these; the app and CLI read them from the profile
/// snapshot to grey out what would be refused.
public struct ManagedLocks: Codable, Equatable, Sendable {
    public struct LockedProfile: Codable, Equatable, Sendable {
        public var name: String
        /// The mode MDM sets, or nil when the profile leaves it to the user.
        public var mode: AppMode?

        public init(name: String, mode: AppMode?) {
            self.name = name
            self.mode = mode
        }
    }

    public var ruleIDs: Set<UUID>
    /// Every profile MDM names. `mode` is set only for one whose `Profiles`
    /// entry sets it.
    public var profiles: [LockedProfile]
    /// Canonical gateway MACs.
    public var bindingMACs: Set<String>
    /// The enforcement switch as MDM sets it, or nil when it is the user's.
    public var enforcement: Bool? = nil
    /// Profiles whose rules nobody can add, change or remove. Optional so a
    /// snapshot from an older helper still decodes.
    public var lockedRuleProfiles: [String]? = nil
    public var profileListLocked: Bool? = nil
    public var uninstallDisabled: Bool? = nil

    public static let none = ManagedLocks(ruleIDs: [], profiles: [], bindingMACs: [])

    public init(ruleIDs: Set<UUID>, profiles: [LockedProfile], bindingMACs: Set<String>) {
        self.ruleIDs = ruleIDs
        self.profiles = profiles
        self.bindingMACs = bindingMACs
    }

    /// `ruleIDs` is what `ManagedPolicySync` recorded as stored, so a managed
    /// rule that could not be stored is not reported as locked.
    public init(_ prefs: ManagedPreferences, ruleIDs: Set<UUID>) {
        var profiles = prefs.profiles.map { LockedProfile(name: $0.name, mode: $0.mode) }
        let named = prefs.rules.filter { ruleIDs.contains($0.id) }.map(\.profile)
            + (prefs.tunnelTriggers ?? []).map(\.profile)
            + prefs.bindings.map(\.profile)
            + prefs.lockedRuleProfiles
        for name in named where name.caseInsensitiveCompare(Profile.alwaysName) != .orderedSame
            && !profiles.contains(where: { $0.name.caseInsensitiveCompare(name) == .orderedSame }) {
            profiles.append(LockedProfile(name: name, mode: nil))
        }
        self.init(ruleIDs: ruleIDs, profiles: profiles, bindingMACs: Set(prefs.bindings.map(\.gatewayMAC)))
        enforcement = prefs.enforcement
        lockedRuleProfiles = prefs.lockedRuleProfiles.isEmpty ? nil : prefs.lockedRuleProfiles
        profileListLocked = prefs.lockProfileList ? true : nil
        uninstallDisabled = prefs.disableUninstall ? true : nil
    }

    public var isEmpty: Bool {
        ruleIDs.isEmpty && profiles.isEmpty && bindingMACs.isEmpty && enforcement == nil
            && (lockedRuleProfiles ?? []).isEmpty && profileListLocked != true && uninstallDisabled != true
    }

    public var isProfileListLocked: Bool { profileListLocked == true }
    public var isUninstallDisabled: Bool { uninstallDisabled == true }

    /// Whether nobody can add, change or remove rules in this profile.
    public func areRulesLocked(inProfile name: String) -> Bool {
        (lockedRuleProfiles ?? []).contains { $0.caseInsensitiveCompare(name) == .orderedSame }
    }

    /// A rule the user cannot edit, disable or remove: set by MDM, or in a
    /// profile whose rules are locked.
    public func isLocked(_ rule: Rule) -> Bool { isManagedRule(rule.id) || areRulesLocked(inProfile: rule.profile) }

    public func profile(named name: String) -> LockedProfile? {
        profiles.first { $0.name.caseInsensitiveCompare(name) == .orderedSame }
    }

    public func isManagedRule(_ id: UUID) -> Bool { ruleIDs.contains(id) }

    // MARK: Refusals. Each returns why the change is refused, or nil.

    /// Applies a client's change to the policy, refusing it if it alters what
    /// MDM set: a managed rule, or a mode MDM sets. MDM's own changes go
    /// through ManagedPolicySync, not through here.
    public func apply(_ change: (inout RuleStore.PolicyDraft) throws -> Void,
                      to draft: inout RuleStore.PolicyDraft) throws {
        let before = draft.rules
        try change(&draft)
        if let refusal = ruleChangeRefusal(before: before, after: draft.rules)
            ?? draft.activeProfileMode.flatMap({ modeRefusal(profileName: draft.activeProfileName, mode: $0) }) {
            throw ProfileValidationError.managedByOrganization(refusal)
        }
    }

    /// A rule change from `before` to `after` (every stored rule, as a policy
    /// draft holds them) that would alter or drop a managed rule. Usage
    /// counters and a signing team the helper learned for a rule that named
    /// none are not the user's edits and pass.
    public func ruleChangeRefusal(before: [Rule], after: [Rule]) -> String? {
        guard !ruleIDs.isEmpty || !(lockedRuleProfiles ?? []).isEmpty else { return nil }
        let afterByID = Dictionary(after.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        for old in before where ruleIDs.contains(old.id) {
            guard let new = afterByID[old.id] else { return "this rule is set by MDM" }
            if Self.comparable(new, learnedFrom: old) != Self.comparable(old, learnedFrom: old) {
                return "this rule is set by MDM"
            }
        }
        let beforeByID = Dictionary(before.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        for old in before where !ruleIDs.contains(old.id) && areRulesLocked(inProfile: old.profile) {
            guard let new = afterByID[old.id],
                  Self.comparable(new, learnedFrom: old) == Self.comparable(old, learnedFrom: old) else {
                return lockedRulesRefusal(old.profile)
            }
        }
        // Added to a locked profile, or moved into one.
        for new in after where !ruleIDs.contains(new.id) && areRulesLocked(inProfile: new.profile) {
            guard let old = beforeByID[new.id] else { return lockedRulesRefusal(new.profile) }
            if !areRulesLocked(inProfile: old.profile) { return lockedRulesRefusal(new.profile) }
        }
        // Rules match highest priority first, so a user rule at or above the
        // managed priority would be judged before the rules MDM set.
        if !ruleIDs.isEmpty {
            for new in after where !ruleIDs.contains(new.id) && new.priority >= ManagedPreferences.rulePriority {
                if beforeByID[new.id]?.priority == new.priority { continue }
                return "rules set by MDM have priority \(ManagedPreferences.rulePriority); other rules must stay below it"
            }
        }
        return nil
    }

    /// Adding a rule to `profile` (the CLI and app check before asking).
    public func ruleAdditionRefusal(profile: String) -> String? {
        areRulesLocked(inProfile: profile) ? lockedRulesRefusal(profile) : nil
    }

    private func lockedRulesRefusal(_ profile: String) -> String {
        let name = profile.caseInsensitiveCompare(Profile.alwaysName) == .orderedSame ? "Always" : profile
        return "rules in \(name) are set by MDM and cannot be added, changed or removed"
    }

    /// Keeps every managed rule exactly as it was, whatever an import did to
    /// it, and returns how many it had to put back.
    @discardableResult
    public func restoreManagedRules(from before: [Rule], into rules: inout [Rule]) -> Int {
        guard !ruleIDs.isEmpty || !(lockedRuleProfiles ?? []).isEmpty else { return 0 }
        var restored = 0
        // A rule the import added to a locked profile is dropped.
        let beforeIDs = Set(before.map(\.id))
        let added = rules.filter { !beforeIDs.contains($0.id) && !ruleIDs.contains($0.id) && areRulesLocked(inProfile: $0.profile) }
        if !added.isEmpty {
            let drop = Set(added.map(\.id))
            rules.removeAll { drop.contains($0.id) }
            restored += added.count
        }
        // A rule the import moved into a locked profile goes back.
        for old in before where !isLocked(old) {
            if let index = rules.firstIndex(where: { $0.id == old.id }), areRulesLocked(inProfile: rules[index].profile) {
                rules[index] = old
                restored += 1
            }
        }
        for old in before where isLocked(old) {
            if let index = rules.firstIndex(where: { $0.id == old.id }) {
                if rules[index] != old {
                    rules[index] = old
                    restored += 1
                }
            } else {
                rules.append(old)
                restored += 1
            }
        }
        return restored
    }

    /// Renaming a managed profile, or changing a mode MDM sets.
    public func profileUpdateRefusal(current: Profile, updated: Profile) -> String? {
        if isProfileListLocked && updated.name != current.name {
            return "profiles are set by MDM and cannot be renamed"
        }
        guard let locked = profile(named: current.name) else { return nil }
        if updated.name != current.name { return "the profile \(current.name) is used by settings from MDM and cannot be renamed" }
        if let mode = locked.mode, updated.mode != mode {
            return "the mode of \(current.name) is set by MDM"
        }
        return nil
    }

    public func profileDeletionRefusal(name: String) -> String? {
        if isProfileListLocked { return "profiles are set by MDM and cannot be deleted" }
        return profile(named: name) != nil ? "the profile \(name) is used by settings from MDM and cannot be deleted" : nil
    }

    public var profileCreationRefusal: String? {
        isProfileListLocked ? "profiles are set by MDM and no new ones can be added" : nil
    }

    /// Setting the mode of the profile named `profileName`.
    public func modeRefusal(profileName: String, mode: AppMode) -> String? {
        guard let locked = profile(named: profileName), let lockedMode = locked.mode, lockedMode != mode else {
            return nil
        }
        return "the mode of \(locked.name) is set by MDM"
    }

    /// Turning enforcement on or off against what MDM sets.
    public func enforcementRefusal(enabled: Bool) -> String? {
        guard let enforcement, enforcement != enabled else { return nil }
        return enforcement ? "enforcement is kept on by MDM" : "enforcement is kept off by MDM"
    }

    /// Unbinding a network, or binding it to another profile.
    public func bindingRefusal(gatewayMAC: String) -> String? {
        guard let canonical = GatewayMAC.normalized(gatewayMAC), bindingMACs.contains(canonical) else { return nil }
        return "the profile used on this network is set by MDM"
    }

    private static func comparable(_ rule: Rule, learnedFrom original: Rule) -> Rule {
        var copy = rule
        copy.hitCount = 0
        copy.lastUsedAt = nil
        if original.processTeamId == nil { copy.processTeamId = nil }
        return copy
    }
}
