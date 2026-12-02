#!/usr/bin/env bash
# Checks MDM-managed preferences: how the managed plist is read (all or
# nothing), how managed profiles, bindings and rules are applied to the store
# without touching the user's own rules, and how a managed tunnel switch and
# LockSettings refuse changes from the app. Compiled from Sources/Shared.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-managed.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT
HELPER="$ROOT/Sources/Helper/HelperService.swift"

fail() { printf 'managed preferences verification: FAIL: %s\n' "$*" >&2; exit 1; }
pass() { printf 'managed preferences verification: PASS: %s\n' "$*"; }

grep -Fq 'if ManagedPolicySync.managedRuleIDs(in: store).contains(id) {' "$HELPER" \
  || fail "the helper lets the app delete a rule MDM set"
grep -Fq 'self?.managed.tunnelTriggers != nil ? "VPN triggers are set by MDM" : nil' "$HELPER" \
  || fail "the helper lets the app change managed VPN triggers"
grep -Fq 'if let managed = self?.managed.tunnelTriggers { return managed }' "$HELPER" \
  || fail "managed VPN triggers no longer take precedence over the stored ones"
start_body="$(awk '/^    func start\(\) \{/{f=1} f{print} f&&/^    }$/{exit}' "$HELPER")"
grep -Fq 'managedWatcher.start()' <<<"$start_body" || fail "the helper never starts watching managed preferences"
grep -Fq 'let state = try store.mutateActivePolicy { try locks.apply(change, to: &$0) }' "$HELPER" \
  || fail "the helper's policy changes no longer go through ManagedLocks.apply"
grep -Fq 'locks.restoreManagedRules(from: before, into: &draft.rules)' "$HELPER" \
  || fail "a rule import can change rules MDM set"
grep -Fq 'profiles.managedLocks = {' "$HELPER" || fail "the profile commands do not know what MDM locked"
[ "$(grep -c 'managedLocks().enforcementRefusal(enabled:' "$HELPER")" -ge 4 ] \
  || fail "a client can turn enforcement or pf against MDM's Enforcement"
grep -A3 'extensionPusher?.push()' "$HELPER" | grep -Fq 'applyManagedEnforcement()' || fail "a managed change does not apply Enforcement"
pass "the helper gives managed values precedence and refuses changes to them"
grep -Fq 'guard !isDisabledByOrganization else { return }' "$ROOT/Sources/GUI/Views/UninstallView.swift" \
  || fail "the app can start an uninstall MDM turned off"
[ "$(grep -c 'guard !isDisabledByOrganization else { return }' "$ROOT/Sources/GUI/Views/UninstallView.swift")" -ge 2 ] \
  || fail "the uninstall can begin without opening the sheet"
grep -Fq 'if ManagedPreferences.uninstallIsDisabled() {' "$ROOT/Sources/GUI/App/FreeSnitchApp.swift" \
  || fail "Homebrew can make the app remove its network extension against DisableUninstall"
grep -Fq 'if let refusal = locks.profileCreationRefusal {' "$ROOT/Sources/Shared/ProfileCommand.swift" \
  || fail "a profile can be added against LockProfileList"
grep -Fq '.disabled(!profileClient.isAvailable || managedLocks.isProfileListLocked)' "$ROOT/Sources/GUI/Views/ProfilesSettings.swift" \
  || fail "the app offers to add a profile against LockProfileList"
grep -Fq 'managedLocks?.isLocked(r) == true' "$ROOT/Sources/GUI/Views/RulesManager.swift" \
  || fail "the rules window offers to edit rules in a locked profile"
grep -Fq 'blocklists.rebuildFromStore()' <<<"$(grep -A12 'Managed preferences purged' "$HELPER")" \
  || fail "a blocklist purge does not reach the DNS proxy"
pass "the app, CLI and helper honour the optional locks and DisableUninstall"

cat > "$TMP/main.swift" <<'SWIFT'
import Foundation

var failures = 0
func check(_ name: String, _ condition: Bool) {
    print("managed preferences harness: \(condition ? "PASS" : "FAIL"): \(name)")
    if !condition { failures += 1 }
}
func refused(_ dict: [String: Any]) -> Bool { (try? ManagedPreferences.parse(dict)) == nil }

let dir = CommandLine.arguments[1]
let plistPath = dir + "/io.isaaclins.freesnitch.plist"

// 1. Reading the file.
check("no file means not managed", (try? ManagedPreferences.read(path: plistPath)) == .some(nil))
try! Data("not a plist".utf8).write(to: URL(fileURLWithPath: plistPath))
check("an unreadable file throws instead of looking unmanaged", (try? ManagedPreferences.read(path: plistPath)) == nil)

let full: [String: Any] = [
    "LockSettings": true,
    "HelperDeliversPolicy": true,
    "VPNTriggers": [["Profile": "Work", "When": "connected"], ["Profile": "Restricted", "When": "disconnected"]],
    "Profiles": [["Name": "Work", "Mode": "silentAllow"], ["Name": "Restricted", "Mode": "silentDeny"]],
    "Rules": [
        ["Host": "*.teamviewer.com", "Profile": "Restricted", "Comment": "remote support"],
        ["BundleID": "com.tinyspeck.slackmacgap", "TeamID": "BQR82RBBHL"],
        ["Host": "ads.example", "Action": "deny"],
        ["BundleID": "com.example.Unwanted", "Action": "deny"],
    ],
    "NetworkBindings": [["GatewayMAC": "AA-BB-CC-DD-EE-01", "Profile": "Work"]],
]
let data = try! PropertyListSerialization.data(fromPropertyList: full, format: .xml, options: 0)
try! data.write(to: URL(fileURLWithPath: plistPath))
let prefs = try! ManagedPreferences.read(path: plistPath)!
check("the file is read", prefs.lockSettings && prefs.helperDeliversPolicy && prefs.rules.count == 4 && prefs.profiles.count == 2)
check("the VPN triggers are read",
      prefs.tunnelTriggers == [TunnelTrigger(service: nil, whenConnected: true, profile: "Work"),
                               TunnelTrigger(service: nil, whenConnected: false, profile: "Restricted")])
check("bindings are normalized", prefs.bindings.first?.gatewayMAC == "aa:bb:cc:dd:ee:01")
check("managed rules sit above user rules and are grouped",
      prefs.rules.allSatisfy { $0.priority > 100 && $0.groupName == ManagedPreferences.ruleGroupName })
check("a deny may name a bundle id without a team", prefs.rules[3].action == .deny && prefs.rules[3].processTeamId == nil)
check("ids are stable across reads", (try! ManagedPreferences.parse(full)).rules.map(\.id) == prefs.rules.map(\.id))

// 2. All or nothing.
check("an allow naming a bundle id without its team refuses the whole set",
      refused(["Rules": [["Host": "ok.example"], ["BundleID": "com.example.App"]]]))
check("an unknown action is refused", refused(["Rules": [["Host": "x.example", "Action": "ask"]]]))
check("an entry that matches everything is refused", refused(["Rules": [["Comment": "all"]]]))
check("a bad mode is refused", refused(["Profiles": [["Name": "X", "Mode": "loud"]]]))
check("Always cannot be created", refused(["Profiles": [["Name": "always"]]]))
check("a bad MAC is refused", refused(["NetworkBindings": [["GatewayMAC": "nope", "Profile": "Work"]]]))
check("a trigger without When is refused", refused(["VPNTriggers": [["Profile": "Work"]]]))
check("two triggers with one condition are refused",
      refused(["VPNTriggers": [["Profile": "Work", "When": "connected"], ["Profile": "Other", "When": "connected"]]]))
check("a trigger for one VPN service is read",
      (try? ManagedPreferences.parse(["VPNTriggers": [["Profile": "Work", "When": "connected", "Service": "ABC"]]]))?
        .tunnelTriggers?.first?.service == "ABC")

// 3. Applying to a real store.
let store = try RuleStore(path: dir + "/rules.sqlite")
func rules(_ profile: String? = nil) -> [Rule] { (try? store.allRules(profile: profile)) ?? [] }
let userRule = Rule(remoteHost: "mine.example", action: .allow, scope: .domain)
_ = try store.mutatePolicy { $0.rules.append(userRule) }
let first = try ManagedPolicySync.apply(prefs, to: store)
check("missing profiles are created with their modes",
      first.createdProfiles == ["Work", "Restricted"] && store.profile(named: "Restricted")?.mode == .silentDeny)
check("the binding is stored", store.networkBinding(forGatewayMAC: "aa:bb:cc:dd:ee:01")?.profileName == "Work")
check("every managed rule is stored", first.addedRules == 4 && Set(rules().map(\.id)).isSuperset(of: prefs.rules.map(\.id)))
check("a managed rule keeps its profile", rules("Restricted").contains { $0.remoteHost == "*.teamviewer.com" })
check("the user's own rule is untouched", rules().contains { $0.id == userRule.id })
check("their ids are remembered", ManagedPolicySync.managedRuleIDs(in: store) == Set(prefs.rules.map(\.id)))
let again = try ManagedPolicySync.apply(prefs, to: store)
check("applying the same set again changes nothing", !again.policyChanged && again.createdProfiles.isEmpty)
_ = try store.setProfileMode(name: "Restricted", mode: .alert)
let modeReset = try ManagedPolicySync.apply(prefs, to: store)
check("a mode MDM sets back counts as a policy change, so it is pushed at once",
      modeReset.policyChanged && modeReset.changedModes == ["Restricted"] && store.profile(named: "Restricted")?.mode == .silentDeny)

_ = try store.mutatePolicy { draft in
    if let i = draft.rules.firstIndex(where: { $0.id == prefs.rules[1].id }) { draft.rules[i].enabled = false }
}
check("a managed rule the user disabled is restored", try ManagedPolicySync.apply(prefs, to: store).addedRules == 1
      && (rules().first { $0.id == prefs.rules[1].id }?.enabled == true))

var fewer = prefs
fewer.rules = Array(prefs.rules.prefix(2))
let shrink = try ManagedPolicySync.apply(fewer, to: store)
check("a rule MDM no longer sends is removed", shrink.removedRules == 2 && !(rules().contains { $0.id == prefs.rules[3].id }))
check("the user's rule survives that too", rules().contains { $0.id == userRule.id })
let cleared = try ManagedPolicySync.apply(.none, to: store)
check("with no managed file, every managed rule is removed", cleared.removedRules == 2 && ManagedPolicySync.managedRuleIDs(in: store).isEmpty)
check("and still the user's rule stays", rules().contains { $0.id == userRule.id })

var orphan = ManagedPreferences.none
orphan.rules = try ManagedPreferences.parse(["Rules": [["Host": "x.example", "Profile": "Nowhere"]]]).rules
let orphanOutcome = try ManagedPolicySync.apply(orphan, to: store)
check("a rule for a missing profile is reported, not stored", orphanOutcome.addedRules == 0 && orphanOutcome.problems.count == 1)

// 4. Precedence and locking through the coordinator, wired as the helper does.
final class NoGateway: GatewayMACProviding, @unchecked Sendable { func currentGatewayMAC() -> String? { nil } }
_ = try ManagedPolicySync.apply(prefs, to: store)
let coordinator = ProfileCoordinator(store: store, watcher: GatewayMACWatcher(provider: NoGateway()))
var managed = prefs
coordinator.tunnelTriggers = { if let t = managed.tunnelTriggers { return t }; return try store.tunnelTriggers() }
coordinator.triggerEditRefusal = { managed.tunnelTriggers != nil ? "VPN triggers are set by MDM" : nil }
coordinator.userSwitchRefusal = {
    guard managed.lockSettings, let t = managed.tunnelTriggers, let connected = coordinator.currentTunnelConnected,
          TunnelTrigger.winner(t, connected: connected) != nil else { return nil }
    return "the profile follows a VPN trigger set by MDM"
}
check("managed triggers apply with nothing stored",
      coordinator.applyObservedTunnelState([]) && store.activeProfileName() == "Restricted")
do { try coordinator.setTunnelTrigger(TunnelTrigger(service: nil, whenConnected: true, profile: "Restricted")); check("the app cannot change managed triggers", false) }
catch { check("the app cannot change managed triggers", true) }
do { _ = try coordinator.activate(profileName: "Work", reason: .user); check("LockSettings refuses a manual pick", false) }
catch { check("LockSettings refuses a manual pick: \(error.localizedDescription)", true) }
check("and the managed profile stays", store.activeProfileName() == "Restricted")
check("the VPN itself still switches", coordinator.applyObservedTunnelState(["SVC"]) && store.activeProfileName() == "Work")
managed.lockSettings = false
check("without LockSettings the user may pick", (try? coordinator.activate(profileName: "Restricted", reason: .user)) != nil)
managed = .none
check("once unmanaged, the app may save a trigger",
      (try? coordinator.setTunnelTrigger(TunnelTrigger(service: nil, whenConnected: true, profile: "Work"))) != nil)

// 5. The helper's watcher: removal, malformed files and repeats.
let watchedPath = dir + "/watched/io.isaaclins.freesnitch.plist"
try FileManager.default.createDirectory(atPath: dir + "/watched", withIntermediateDirectories: true)
let watcher = ManagedPreferencesWatcher(path: watchedPath)
var seen: [ManagedPreferences] = []
watcher.onChange = { seen.append($0) }
watcher.checkNow()
check("no file at start reports unmanaged", seen == [.none])
try! PropertyListSerialization.data(fromPropertyList: ["LockSettings": true], format: .xml, options: 0)
    .write(to: URL(fileURLWithPath: watchedPath))
watcher.checkNow()
check("a new file is reported", seen.count == 2 && seen.last?.lockSettings == true)
watcher.checkNow()
check("an unchanged file is not reported again", seen.count == 2)
try! Data("<plist><dict><key>Rules</key><string>oops".utf8).write(to: URL(fileURLWithPath: watchedPath))
watcher.checkNow()
check("a malformed file is not reported, so what was applied stays", seen.count == 2)
try! PropertyListSerialization.data(fromPropertyList: ["Rules": [["Host": "ok.example"], ["BundleID": "com.example.App"]]], format: .xml, options: 0)
    .write(to: URL(fileURLWithPath: watchedPath))
watcher.checkNow()
check("an invalid entry refuses the whole file", seen.count == 2)
try! PropertyListSerialization.data(fromPropertyList: ["LockSettings": false], format: .xml, options: 0)
    .write(to: URL(fileURLWithPath: watchedPath))
watcher.checkNow()
check("a corrected file is reported", seen.count == 3 && seen.last?.lockSettings == false)
try FileManager.default.removeItem(atPath: watchedPath)
watcher.checkNow()
check("a removal is not reported at once", seen.count == 3)
try! PropertyListSerialization.data(fromPropertyList: ["LockSettings": false], format: .xml, options: 0)
    .write(to: URL(fileURLWithPath: watchedPath))
Thread.sleep(forTimeInterval: ManagedPreferencesWatcher.removalGrace + 0.5)
watcher.checkNow()
check("a file rewritten within the grace (an MDM reinstall) changes nothing", seen.count == 3)
try FileManager.default.removeItem(atPath: watchedPath)
watcher.checkNow()
Thread.sleep(forTimeInterval: ManagedPreferencesWatcher.removalGrace + 0.5)
watcher.checkNow()
check("a removed profile (file gone) reports unmanaged after the grace", seen.count == 4 && seen.last == ManagedPreferences.none)

// 6. Locks: only what MDM sets is locked; anything it leaves out stays editable.
let empty = try! ManagedPreferences.parse([:])
check("an empty profile parses and sets nothing",
      empty == ManagedPreferences.none && ManagedLocks(empty, ruleIDs: []).isEmpty)
check("each key may be given on its own",
      (try? ManagedPreferences.parse(["LockSettings": true])) != nil
        && (try? ManagedPreferences.parse(["VPNProbeAddresses": ["1.1.1.1"]]))?.tunnelProbe != nil
        && (try? ManagedPreferences.parse(["Profiles": [["Name": "OnlyName"]]]))?.profiles.first?.mode == nil
        && (try? ManagedPreferences.parse(["Rules": [["Host": "only.example"]]]))?.rules.count == 1)
let partial = try! ManagedPreferences.parse([
    "Profiles": [["Name": "Work", "Mode": "silentAllow"], ["Name": "Loose"]],
    "Rules": [["Host": "pinned.example", "Profile": "Named"]],
    "NetworkBindings": [["GatewayMAC": "AA:BB:CC:DD:EE:02", "Profile": "Work"]],
])
let locks = ManagedLocks(partial, ruleIDs: Set(partial.rules.map(\.id)))
let work = Profile(name: "Work", mode: .silentAllow)
var renamed = work; renamed.name = "Elsewhere"
var stricter = work; stricter.mode = .silentDeny
var reiconed = work; reiconed.icon = "star"
check("a managed profile cannot be renamed", locks.profileUpdateRefusal(current: work, updated: renamed) != nil)
check("a mode MDM sets cannot be changed", locks.profileUpdateRefusal(current: work, updated: stricter) != nil
      && locks.modeRefusal(profileName: "work", mode: .silentDeny) != nil)
check("setting the same mode is fine", locks.modeRefusal(profileName: "Work", mode: .silentAllow) == nil)
check("what MDM does not set (the symbol) stays editable", locks.profileUpdateRefusal(current: work, updated: reiconed) == nil)
let loose = Profile(name: "Loose", mode: .alert)
var looseDeny = loose; looseDeny.mode = .silentDeny
check("a managed profile without Mode keeps its mode editable",
      locks.profileUpdateRefusal(current: loose, updated: looseDeny) == nil && locks.modeRefusal(profileName: "Loose", mode: .silentDeny) == nil)
check("a managed profile cannot be deleted", locks.profileDeletionRefusal(name: "loose") != nil)
check("a profile a managed rule names cannot be deleted either", locks.profileDeletionRefusal(name: "Named") != nil)
check("the user's own profiles are untouched",
      locks.profileDeletionRefusal(name: "Mine") == nil && locks.modeRefusal(profileName: "Mine", mode: .silentDeny) == nil)
check("a managed binding cannot be removed", locks.bindingRefusal(gatewayMAC: "aa-bb-cc-dd-ee-02") != nil)
check("other bindings stay the user's", locks.bindingRefusal(gatewayMAC: "aa:bb:cc:dd:ee:03") == nil)

let pinned = partial.rules[0]
let mine = Rule(remoteHost: "mine.example", action: .allow, scope: .domain)
func changed(_ edit: (inout Rule) -> Void) -> [Rule] { var r = pinned; edit(&r); return [r, mine] }
check("a managed rule cannot be disabled", locks.ruleChangeRefusal(before: [pinned, mine], after: changed { $0.enabled = false }) != nil)
check("a managed rule cannot be edited", locks.ruleChangeRefusal(before: [pinned, mine], after: changed { $0.action = .deny }) != nil)
check("a managed rule cannot be moved to another profile", locks.ruleChangeRefusal(before: [pinned, mine], after: changed { $0.profile = "Work" }) != nil)
check("a managed rule cannot be removed", locks.ruleChangeRefusal(before: [pinned, mine], after: [mine]) != nil)
check("usage counters are not an edit",
      locks.ruleChangeRefusal(before: [pinned, mine], after: changed { $0.hitCount = 9; $0.lastUsedAt = Date() }) == nil)
var mineOff = mine; mineOff.enabled = false
check("the user's own rules stay editable", locks.ruleChangeRefusal(before: [pinned, mine], after: [pinned, mineOff]) == nil
      && locks.ruleChangeRefusal(before: [pinned, mine], after: [pinned]) == nil)
var loud = Rule(remoteHost: "loud.example", action: .allow, scope: .domain); loud.priority = 2000
check("a new user rule cannot outrank the rules MDM set", locks.ruleChangeRefusal(before: [pinned, mine], after: [pinned, mine, loud]) != nil)
var mineLoud = mine; mineLoud.priority = ManagedPreferences.rulePriority
check("a user rule cannot be raised to the managed priority", locks.ruleChangeRefusal(before: [pinned, mine], after: [pinned, mineLoud]) != nil)
var below = loud; below.priority = ManagedPreferences.rulePriority - 1
check("a user rule just below the managed priority is fine", locks.ruleChangeRefusal(before: [pinned, mine], after: [pinned, mine, below]) == nil)
check("without managed rules any priority is the user's",
      ManagedLocks(ManagedPreferences.none, ruleIDs: []).ruleChangeRefusal(before: [mine], after: [mine, loud]) == nil)
var imported = [mine]
check("an import puts a managed rule back as it was",
      locks.restoreManagedRules(from: [pinned, mine], into: &imported) == 1 && imported.contains(pinned))

// The profile commands, through the shipping service.
let lockStore = try RuleStore(path: dir + "/locks.sqlite")
_ = try ManagedPolicySync.apply(partial, to: lockStore)
_ = try lockStore.createProfile(name: "Named", mode: .alert)
_ = try ManagedPolicySync.apply(partial, to: lockStore)
_ = try lockStore.createProfile(name: "Mine", mode: .alert)
let service = ProfileCommandService(store: lockStore,
                                    coordinator: ProfileCoordinator(store: lockStore, watcher: GatewayMACWatcher(provider: NoGateway())))
let storedLocks = ManagedLocks(partial, ruleIDs: ManagedPolicySync.managedRuleIDs(in: lockStore))
service.managedLocks = { storedLocks }
func refusedCommand(_ command: ProfileCommand) -> Bool {
    do { try service.execute(command); return false } catch { return "\(error)".contains("managedByOrganization") }
}
let storedWork = lockStore.profile(named: "Work")!
var storedWorkDeny = storedWork; storedWorkDeny.mode = .silentDeny
var storedLoose = lockStore.profile(named: "Loose")!; storedLoose.mode = .silentDeny
check("the service refuses a locked mode", refusedCommand(.updateProfile(storedWorkDeny)))
check("the service refuses deleting a managed profile", refusedCommand(.deleteProfile(name: "Work")))
check("the service refuses removing a managed binding", refusedCommand(.unbindNetwork(gatewayMAC: "aa:bb:cc:dd:ee:02")))
check("the service lets the user set a mode MDM leaves out",
      (try? service.execute(.updateProfile(storedLoose))) != nil && lockStore.profile(named: "Loose")?.mode == .silentDeny)
check("the service lets the user delete their own profile", (try? service.execute(.deleteProfile(name: "Mine"))) != nil)
check("the snapshot tells the app what is locked", (try? service.snapshot())?.managedLocks == storedLocks)

// What the helper does with a client's policy change, through the real store.
let editStore = try RuleStore(path: dir + "/edits.sqlite")
let editPrefs = try! ManagedPreferences.parse([
    "Profiles": [["Name": "Work", "Mode": "silentDeny"]],
    "Rules": [["Host": "managed.example", "Action": "deny"]],
])
_ = try ManagedPolicySync.apply(editPrefs, to: editStore)
let editLocks = ManagedLocks(editPrefs, ruleIDs: ManagedPolicySync.managedRuleIDs(in: editStore))
func edit(_ change: (inout RuleStore.PolicyDraft) -> Void) -> Bool {
    (try? editStore.mutateActivePolicy { try editLocks.apply(change, to: &$0) }) != nil
}
func managedRuleStored() -> Rule? {
    (try? editStore.activePolicyState())?.rules.first { $0.remoteHost == "managed.example" }
}
check("the managed rule is in force", managedRuleStored()?.action == .deny)
check("a client cannot remove it", !edit { $0.rules.removeAll { $0.remoteHost == "managed.example" } } && managedRuleStored() != nil)
check("a client cannot disable it", !edit { d in
    if let i = d.rules.firstIndex(where: { $0.remoteHost == "managed.example" }) { d.rules[i].enabled = false } }
      && managedRuleStored()?.enabled == true)
check("a client cannot turn it into an allow", !edit { d in
    if let i = d.rules.firstIndex(where: { $0.remoteHost == "managed.example" }) { d.rules[i].action = .allow } }
      && managedRuleStored()?.action == .deny)
check("a client can still add its own rule", edit { $0.rules.append(Rule(remoteHost: "own.example", action: .allow, scope: .domain)) }
      && (try? editStore.activePolicyState())?.rules.contains { $0.remoteHost == "own.example" } == true)
_ = try editStore.setActiveProfile(name: "Work")
check("a client cannot change the mode MDM set", !edit { $0.activeProfileMode = .alert }
      && editStore.activeProfile()?.mode == .silentDeny)

// 7. Enforcement: true keeps it on, false keeps it off, absent leaves it to the user.
check("Enforcement is read", (try? ManagedPreferences.parse(["Enforcement": true]))?.enforcement == true
      && (try? ManagedPreferences.parse(["Enforcement": false]))?.enforcement == false)
check("without Enforcement the switch is the user's", (try? ManagedPreferences.parse([:]))?.enforcement == nil
      && ManagedLocks(empty, ruleIDs: []).enforcementRefusal(enabled: false) == nil
      && ManagedLocks(empty, ruleIDs: []).enforcementRefusal(enabled: true) == nil)
check("a non-boolean Enforcement is refused", refused(["Enforcement": "yes"]))
let keptOn = ManagedLocks(try! ManagedPreferences.parse(["Enforcement": true]), ruleIDs: [])
check("kept on: turning it off is refused, on is fine",
      keptOn.enforcementRefusal(enabled: false) != nil && keptOn.enforcementRefusal(enabled: true) == nil && !keptOn.isEmpty)
let keptOff = ManagedLocks(try! ManagedPreferences.parse(["Enforcement": false]), ruleIDs: [])
check("kept off: turning it on is refused", keptOff.enforcementRefusal(enabled: true) != nil && keptOff.enforcementRefusal(enabled: false) == nil)

// 8. Optional keys: purges, rule locks per profile, the profile list, uninstall.
let none = try! ManagedPreferences.parse([:])
check("none of the new keys is required, and each is off when absent",
      !none.purgeUnmanagedProfiles && !none.purgeUnmanagedRules && !none.purgeUnmanagedBlocklists
      && !none.disableUninstall && !none.lockProfileList && none.lockedRuleProfiles.isEmpty)
for key in ["PurgeUnmanagedProfiles", "PurgeUnmanagedRules", "PurgeUnmanagedRulesInLockedProfiles", "PurgeUnmanagedBlocklists", "DisableUninstall", "LockProfileList", "LockSettings", "HelperDeliversPolicy"] {
    check("a non-boolean \(key) is refused", refused([key: "yes"]))
}
check("LockRulesInProfiles must be a list of names", refused(["LockRulesInProfiles": "Always"]) && refused(["LockRulesInProfiles": [""]]))
check("Always is read in any case", (try? ManagedPreferences.parse(["LockRulesInProfiles": ["ALWAYS", "Restricted"]]))?.lockedRuleProfiles == ["always", "Restricted"])

// Managed rule profile names match in any case, like profile names elsewhere.
let caseStore = try RuleStore(path: dir + "/case.sqlite")
_ = try caseStore.createProfile(name: "Restricted", mode: .silentDeny)
_ = try ManagedPolicySync.apply(try ManagedPreferences.parse(["Rules": [
    ["Host": "a.example", "Action": "deny", "Profile": "Always"],
    ["Host": "b.example", "Action": "deny", "Profile": "ALWAYS"],
    ["Host": "c.example", "Profile": "restricted"],
]]), to: caseStore)
let caseRules = (try? caseStore.allRules()) ?? []
check("Profile Always in any case is the Always layer",
      caseRules.filter { $0.profile == Profile.alwaysName && ["a.example", "b.example"].contains($0.remoteHost ?? "") }.count == 2)
check("a profile named in another case is stored under its own spelling",
      caseRules.contains { $0.remoteHost == "c.example" && $0.profile == "Restricted" })
_ = try caseStore.setActiveProfile(name: "Restricted")
check("and is in that profile's active policy",
      (try? caseStore.activePolicyState())?.rules.contains { $0.remoteHost == "c.example" } == true)
check("its id does not depend on the case used",
      ManagedPolicySync.managedRuleIDs(in: caseStore).count == 3)

let purgeStore = try RuleStore(path: dir + "/purge.sqlite")
_ = try purgeStore.createProfile(name: "Mine", mode: .alert)
_ = try purgeStore.createProfile(name: "Restricted", mode: .alert)
let mineRule = Rule(remoteHost: "mine.example", action: .allow, scope: .domain, profile: "Mine")
let alwaysRule = Rule(remoteHost: "always.example", action: .allow, scope: .domain)
let restrictedUserRule = Rule(remoteHost: "sneaky.example", action: .allow, scope: .domain, profile: "Restricted")
_ = try purgeStore.mutatePolicy { $0.rules += [mineRule, alwaysRule, restrictedUserRule] }
let ownList = try purgeStore.addLocalBlocklist(name: "Mine list", domains: ["ads.example"], profileName: "Restricted")
let builtIn = purgeStore.allBlocklists().first { list in RuleStore.builtInBlocklists.contains { $0.url == list.url } }!
try purgeStore.setBlocklistEnabled(id: builtIn.id, profileName: "Mine", enabled: true)
let purgeDict: [String: Any] = [
    "Profiles": [["Name": "Restricted", "Mode": "silentDeny"]],
    "Rules": [["Host": "*.teamviewer.com", "Profile": "Restricted"]],
]
// Without the purge keys nothing of the user's is touched.
let kept = try ManagedPolicySync.apply(try ManagedPreferences.parse(purgeDict), to: purgeStore)
check("without purge keys the user's profiles, rules and lists stay",
      kept.purgedProfiles.isEmpty && kept.purgedRules == 0 && kept.purgedBlocklists.isEmpty
      && purgeStore.profile(named: "Mine") != nil && purgeStore.allBlocklists().contains { $0.id == ownList.id })
_ = try purgeStore.setActiveProfile(name: "Mine")
var purgeAll = purgeDict
purgeAll["PurgeUnmanagedProfiles"] = true
purgeAll["PurgeUnmanagedRules"] = true
purgeAll["PurgeUnmanagedBlocklists"] = true
let purgePrefs = try ManagedPreferences.parse(purgeAll)
let purged = try ManagedPolicySync.apply(purgePrefs, to: purgeStore)
let left = (try? purgeStore.allRules()) ?? []
check("unmanaged profiles are deleted, MDM's and default stay",
      purged.purgedProfiles.contains("Mine") && purgeStore.profile(named: "Mine") == nil
      && purgeStore.profile(named: "Restricted") != nil && purgeStore.profile(named: Profile.defaultName) != nil)
check("the active profile being purged leaves default active", purgeStore.activeProfileName() == Profile.defaultName)
check("unmanaged rules are deleted everywhere, Always included",
      !left.contains { [mineRule.id, alwaysRule.id, restrictedUserRule.id].contains($0.id) } && purged.purgedRules >= 2)
check("MDM's rules stay", Set(left.map(\.id)) == ManagedPolicySync.managedRuleIDs(in: purgeStore) && !left.isEmpty)
check("the user's blocklist is deleted, built-in ones stay but no profile uses them",
      !purgeStore.allBlocklists().contains { $0.id == ownList.id } && purgeStore.allBlocklists().contains { $0.id == builtIn.id }
      && purgeStore.allProfiles().allSatisfy { ((try? purgeStore.selectedBlocklistIDs(profileName: $0.name)) ?? []).isEmpty })
check("a purge republishes the policy", purged.policyChanged)
check("purging again finds nothing", !(try ManagedPolicySync.apply(purgePrefs, to: purgeStore)).policyChanged)

// Purging only in the locked profiles.
let scopedStore = try RuleStore(path: dir + "/scoped.sqlite")
_ = try scopedStore.createProfile(name: "MDM Work", mode: .silentAllow)
_ = try scopedStore.createProfile(name: "MDM Restricted", mode: .silentDeny)
let workOwn = Rule(remoteHost: "block-me.example", action: .deny, scope: .domain, profile: "MDM Work")
let alwaysOwn = Rule(remoteHost: "always-own.example", action: .allow, scope: .domain)
let restrictedOwn = Rule(remoteHost: "restricted-own.example", action: .allow, scope: .domain, profile: "MDM Restricted")
_ = try scopedStore.mutatePolicy { $0.rules += [workOwn, alwaysOwn, restrictedOwn] }
let scopedPrefs = try ManagedPreferences.parse([
    "Profiles": [["Name": "MDM Work"], ["Name": "MDM Restricted"]],
    "LockRulesInProfiles": ["Always", "MDM Restricted"],
    "PurgeUnmanagedRulesInLockedProfiles": true,
])
let scoped = try ManagedPolicySync.apply(scopedPrefs, to: scopedStore)
let scopedLeft = Set(((try? scopedStore.allRules()) ?? []).map(\.id))
check("purging in locked profiles removes the user's rules there only",
      scoped.purgedRules == 2 && scopedLeft.contains(workOwn.id) && !scopedLeft.contains(alwaysOwn.id) && !scopedLeft.contains(restrictedOwn.id))
check("it is off without the key", !(try! ManagedPreferences.parse([:])).purgeUnmanagedRulesInLockedProfiles)

// Rule locks per profile.
let ruleLocked = ManagedLocks(try! ManagedPreferences.parse(["LockRulesInProfiles": ["Always", "Restricted"]]), ruleIDs: [])
let inAlways = Rule(remoteHost: "a.example", action: .allow, scope: .domain)
let inWork = Rule(remoteHost: "w.example", action: .allow, scope: .domain, profile: "Work")
check("adding to a locked profile is refused", ruleLocked.ruleChangeRefusal(before: [], after: [inAlways]) != nil
      && ruleLocked.ruleAdditionRefusal(profile: "always") != nil && ruleLocked.ruleAdditionRefusal(profile: "restricted") != nil)
check("adding elsewhere is fine", ruleLocked.ruleChangeRefusal(before: [], after: [inWork]) == nil
      && ruleLocked.ruleAdditionRefusal(profile: "Work") == nil)
var edited = inAlways; edited.action = .deny
check("changing or removing a rule in a locked profile is refused",
      ruleLocked.ruleChangeRefusal(before: [inAlways], after: [edited]) != nil
      && ruleLocked.ruleChangeRefusal(before: [inAlways], after: []) != nil)
var moved = inWork; moved.profile = Profile.alwaysName
check("moving a rule into a locked profile is refused", ruleLocked.ruleChangeRefusal(before: [inWork], after: [moved]) != nil)
var counted = inAlways; counted.hitCount = 9; counted.lastUsedAt = Date()
check("usage counters in a locked profile still update", ruleLocked.ruleChangeRefusal(before: [inAlways], after: [counted]) == nil)
check("a rule in a locked profile counts as locked", ruleLocked.isLocked(inAlways) && !ruleLocked.isLocked(inWork))
var lockedImport = [Rule(remoteHost: "new.example", action: .allow, scope: .domain), moved]
let undone = ruleLocked.restoreManagedRules(from: [inAlways, inWork], into: &lockedImport)
check("an import cannot add to, move into or drop from a locked profile",
      undone == 3 && lockedImport.contains(inAlways) && lockedImport.contains(inWork) && lockedImport.count == 2)
check("the locked profile is protected from rename and delete",
      ruleLocked.profileDeletionRefusal(name: "Restricted") != nil && ruleLocked.profile(named: "Always") == nil)
check("with no lock key nothing extra is locked", ManagedLocks(none, ruleIDs: []).ruleChangeRefusal(before: [], after: [inAlways]) == nil)

// The profile list.
let listLocked = ManagedLocks(try! ManagedPreferences.parse(["LockProfileList": true]), ruleIDs: [])
let someProfile = Profile(name: "Home", mode: .alert)
var listRenamed = someProfile; listRenamed.name = "Elsewhere"
var remoded = someProfile; remoded.mode = .silentDeny
check("profiles cannot be added, renamed or deleted",
      listLocked.profileCreationRefusal != nil && listLocked.profileDeletionRefusal(name: "Home") != nil
      && listLocked.profileUpdateRefusal(current: someProfile, updated: listRenamed) != nil && !listLocked.isEmpty)
check("their modes stay the user's unless MDM sets them", listLocked.profileUpdateRefusal(current: someProfile, updated: remoded) == nil)
check("without the key profiles can be added", ManagedLocks(none, ruleIDs: []).profileCreationRefusal == nil)
let lockedService = ProfileCommandService(store: purgeStore, coordinator: ProfileCoordinator(store: purgeStore, watcher: GatewayMACWatcher(provider: NoGateway())))
lockedService.managedLocks = { listLocked }
check("the profile command refuses a new profile", (try? lockedService.execute(.createProfile(name: "New", mode: .alert, icon: "shield"))) == nil
      && purgeStore.profile(named: "New") == nil)

// Uninstall.
let uninstallPath = dir + "/uninstall.plist"
check("no file leaves uninstall available", !ManagedPreferences.uninstallIsDisabled(path: uninstallPath))
(["DisableUninstall": "yes"] as NSDictionary).write(toFile: uninstallPath, atomically: true)
check("a value other than true leaves it available", !ManagedPreferences.uninstallIsDisabled(path: uninstallPath))
(["DisableUninstall": true] as NSDictionary).write(toFile: uninstallPath, atomically: true)
check("DisableUninstall true turns it off", ManagedPreferences.uninstallIsDisabled(path: uninstallPath)
      && ManagedLocks(try! ManagedPreferences.parse(["DisableUninstall": true]), ruleIDs: []).isUninstallDisabled)

if failures > 0 { print("managed preferences harness: \(failures) FAILURES"); exit(1) }
print("managed preferences harness: PASS (all checks)")
SWIFT

xcrun swiftc -sdk "$(xcrun --show-sdk-path)" -target arm64-apple-macos13.0 \
  "$ROOT"/Sources/Shared/*.swift "$ROOT/Sources/Helper/ManagedPreferencesWatcher.swift" "$TMP/main.swift" -lsqlite3 -o "$TMP/run"
"$TMP/run" "$TMP"
