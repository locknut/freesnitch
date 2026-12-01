#!/usr/bin/env bash
# The VPN probe addresses: the public addresses whose routes decide whether a
# VPN owns the default route (see TunnelStatus). The standard ones are used
# unless the user (Settings, `freesnitch settings vpn-probes`) or MDM
# (`VPNProbeAddresses`) set others, for a VPN that leaves one of the
# standard addresses out of its tunnel on purpose.
#
# Compiles the shipping Sources/Shared code and checks validation, storage,
# precedence, the managed key, the profile command and the monitor picking up
# new addresses; static checks pin the helper, CLI and Settings wiring.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-tunnel-probes.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

fail() { printf 'tunnel probes: FAIL: %s\n' "$*" >&2; exit 1; }
pass() { printf 'tunnel probes: PASS: %s\n' "$*"; }

HELPER="$ROOT/Sources/Helper/HelperService.swift"
grep -Fq 'TunnelProbeStatus.resolve(managed: managed.tunnelProbe' "$HELPER" || fail "the helper does not put MDM's addresses first"
grep -Fq 'tunnelMonitor.setProbe(resolved.probe)' "$HELPER" || fail "the helper does not hand new addresses to the monitor"
grep -Fq 'throw TunnelProbeCommandError.managedByOrganization' "$HELPER" || fail "the helper lets the user change MDM's addresses"
grep -A4 'managedStorage = prefs' "$HELPER" | grep -Fq 'applyTunnelProbes()' || fail "a managed change does not apply the addresses"
grep -Fq 'read(probe: .standard)' "$HELPER" && fail "the helper still reads VPN services with the standard addresses only"
pass "the helper resolves, applies and protects the addresses"
grep -Fq 'case "vpn-probes"' "$ROOT/Sources/CLI/CLIParser.swift" || fail "the CLI has no settings vpn-probes"
grep -Fq '.setTunnelProbes(addresses:' "$ROOT/Sources/CLI/CLIRunner.swift" || fail "the CLI does not send the change to the helper"
grep -Fq 'VPNProbeSettingsSection(profileClient:' "$ROOT/Sources/GUI/Views/SettingsView.swift" || fail "Settings does not show VPN detection"
pass "the CLI and Settings can show and change them"

cat > "$TMP/main.swift" <<'SWIFT'
import Foundation

var failures = 0
func check(_ name: String, _ condition: Bool) {
    print("tunnel probe harness: \(condition ? "PASS" : "FAIL"): \(name)")
    if !condition { failures += 1 }
}
func rejects(_ list: [String]) -> Bool { (try? TunnelProbe(addresses: list)) == nil }

// 1. Validation.
let mixed = try! TunnelProbe(addresses: [" 9.9.9.9", "2606:4700:4700:0:0:0:0:1111", "9.9.9.9", "1.0.0.1"])
check("families are split, order kept, duplicates dropped", mixed.ipv4 == ["9.9.9.9", "1.0.0.1"])
check("IPv6 is written in its short form", mixed.ipv6 == ["2606:4700:4700::1111"])
check("addresses list IPv4 first", mixed.addresses == ["9.9.9.9", "1.0.0.1", "2606:4700:4700::1111"])
check("the standard addresses validate", (try? TunnelProbe(addresses: TunnelProbe.standard.addresses)) == .standard)
for bad in ["10.1.2.3", "172.16.0.1", "192.168.1.1", "100.64.0.1", "100.96.0.7", "127.0.0.1", "169.254.1.1",
            "0.1.2.3", "224.0.0.251", "255.255.255.255", "192.0.0.8", "198.18.0.1"] {
    check("refuses the non-public IPv4 \(bad)", rejects([bad]))
}
for bad in ["::1", "::", "fe80::1", "fd00::1", "ff02::1", "::ffff:1.1.1.1", "64:ff9b::101:101"] {
    check("refuses the non-public IPv6 \(bad)", rejects(["1.1.1.1", bad]))
}
check("refuses something that is no address", rejects(["1.1.1.1", "dns.google"]))
check("needs one IPv4", rejects(["2606:4700:4700::1111"]))
check("needs at least one address", rejects([]) && rejects(["  "]))
check("at most 8 of a family", rejects((1...9).map { "8.8.8.\($0)" }) && !rejects((1...8).map { "8.8.8.\($0)" }))
check("a typed list splits on commas, spaces and lines", TunnelProbe.split("1.1.1.1, 8.8.8.8\n9.9.9.9;2001:4860:4860::8888") ==
      ["1.1.1.1", "8.8.8.8", "9.9.9.9", "2001:4860:4860::8888"])

// 2. Stored on this Mac.
let store = try! RuleStore(path: CommandLine.arguments[1])
check("nothing stored at first", TunnelProbeSettings.stored(in: store) == nil && !TunnelProbeSettings.storedValueIsInvalid(in: store))
let saved = try! TunnelProbeSettings.save(["9.9.9.9", "2620:fe::fe"], in: store)
check("saved addresses read back", TunnelProbeSettings.stored(in: store) == saved && saved?.ipv4 == ["9.9.9.9"])
check("an invalid list is refused and the stored one kept",
      (try? TunnelProbeSettings.save(["10.0.0.1"], in: store)) == nil && TunnelProbeSettings.stored(in: store) == saved)
try! TunnelProbeSettings.save(nil, in: store)
check("reset clears them", TunnelProbeSettings.stored(in: store) == nil)
try! store.setSetting(TunnelProbeSettings.settingKey, "[\"192.168.1.1\"]")
check("a stored value that no longer validates counts as unset, and is reported",
      TunnelProbeSettings.stored(in: store) == nil && TunnelProbeSettings.storedValueIsInvalid(in: store))
try! TunnelProbeSettings.save(nil, in: store)

// 3. Precedence: MDM, then this Mac, then the standard ones.
let custom = try! TunnelProbe(addresses: ["9.9.9.9"])
let managedProbe = try! TunnelProbe(addresses: ["1.0.0.1", "8.8.4.4"])
check("standard when nobody set any", TunnelProbeStatus.resolve(managed: nil, custom: nil).1.source == .standard
      && TunnelProbeStatus.resolve(managed: nil, custom: nil).0 == .standard)
check("this Mac's over the standard ones", TunnelProbeStatus.resolve(managed: nil, custom: custom).0 == custom
      && TunnelProbeStatus.resolve(managed: nil, custom: custom).1.source == .custom)
check("MDM's over this Mac's", TunnelProbeStatus.resolve(managed: managedProbe, custom: custom).0 == managedProbe
      && TunnelProbeStatus.resolve(managed: managedProbe, custom: custom).1.source == .managed)
check("the status always offers the standard ones as defaults",
      TunnelProbeStatus.resolve(managed: managedProbe, custom: nil).1.defaults == TunnelProbe.standard.addresses)

// 4. MDM: VPNProbeAddresses.
let parsed = try? ManagedPreferences.parse(["VPNProbeAddresses": ["1.0.0.1", "8.8.4.4"]])
check("VPNProbeAddresses is read", parsed?.tunnelProbe == managedProbe)
check("absent means not managed", (try? ManagedPreferences.parse([:]))?.tunnelProbe == nil)
func refused(_ value: Any) -> Bool {
    do { _ = try ManagedPreferences.parse(["VPNProbeAddresses": value]); return false } catch { return true }
}
check("a private address refuses the whole managed set", refused(["1.1.1.1", "10.0.0.1"]))
check("not an array is refused", refused("1.1.1.1"))
check("a non-text entry is refused", refused(["1.1.1.1", 7]))
check("an IPv6-only list is refused", refused(["2606:4700:4700::1111"]))

// 5. The profile command.
let coordinator = ProfileCoordinator(store: store, watcher: GatewayMACWatcher(provider: NoGateway()))
let service = ProfileCommandService(store: store, coordinator: coordinator)
check("an older helper refuses the change instead of ignoring it",
      (try? service.execute(.setTunnelProbes(addresses: ["9.9.9.9"]))) == nil)
var managedNow: TunnelProbe?
var applied: [TunnelProbe] = []
service.tunnelProbeStatus = { TunnelProbeStatus.resolve(managed: managedNow, custom: TunnelProbeSettings.stored(in: store)).1 }
service.setTunnelProbes = { addresses in
    guard managedNow == nil else { throw TunnelProbeCommandError.managedByOrganization }
    try TunnelProbeSettings.save(addresses, in: store)
    applied.append(TunnelProbeStatus.resolve(managed: managedNow, custom: TunnelProbeSettings.stored(in: store)).0)
}
check("the snapshot reports the standard addresses", (try? service.execute(.snapshot))?.tunnelProbes?.source == .standard)
let afterSet = try? service.execute(.setTunnelProbes(addresses: ["9.9.9.9", "149.112.112.112"]))
check("set: the snapshot reports them as this Mac's", afterSet?.tunnelProbes?.addresses == ["9.9.9.9", "149.112.112.112"]
      && afterSet?.tunnelProbes?.source == .custom && applied.last?.ipv4 == ["9.9.9.9", "149.112.112.112"])
check("an invalid set is refused", (try? service.execute(.setTunnelProbes(addresses: ["192.168.0.1"]))) == nil)
managedNow = managedProbe
check("while MDM sets them, a change is refused", (try? service.execute(.setTunnelProbes(addresses: ["9.9.9.9"]))) == nil)
check("and the snapshot shows MDM's", (try? service.execute(.snapshot))?.tunnelProbes?.source == .managed)
managedNow = nil
let afterReset = try? service.execute(.setTunnelProbes(addresses: nil))
check("reset goes back to the standard ones", afterReset?.tunnelProbes?.source == .standard && applied.last == .standard)
for command in [ProfileCommand.setTunnelProbes(addresses: nil), .setTunnelProbes(addresses: ["9.9.9.9"])] {
    let data = try! ProfileTransportBoundary.encodeRequest(command)
    let back = try! ProfileTransportBoundary.decodeRequest(data)
    if case .setTunnelProbes(let a) = back, case .setTunnelProbes(let b) = command { check("the command survives transport (\(String(describing: b)))", a == b) }
    else { check("the command survives transport", false) }
}

// 6. The monitor reads with the new addresses.
final class Recorder: TunnelEnvironmentReading, @unchecked Sendable {
    var probes: [TunnelProbe] = []
    func read(probe: TunnelProbe) -> TunnelEnvironment {
        probes.append(probe)
        // The tunnel routes 9.9.9.9 only: a VPN that leaves 1.1.1.1 out.
        let routes = probe.ipv4.map { $0 == "9.9.9.9" ? "utun0" : "en0" } as [String?]
        return TunnelEnvironment(
            store: ["State:/Network/Service/VPN1/IPv4": ["InterfaceName": "utun0", "Addresses": ["100.96.0.7"]]],
            interfaces: ["en0": TunnelInterfaceState(isUp: true, addresses: ["192.168.1.2"]),
                         "utun0": TunnelInterfaceState(isUp: true, addresses: ["100.96.0.7"])],
            ipv4ProbeRoutes: routes, ipv6ProbeRoutes: probe.ipv6.map { _ in nil })
    }
}
final class Clock: @unchecked Sendable { var now: TimeInterval = 1000 }
let clock = Clock()
let recorder = Recorder()
let monitor = TunnelMonitor(reader: recorder, debouncer: TunnelSetDebouncer(upHold: 0, upReadings: 1), pollInterval: 3600, now: { clock.now })
var reports: [Set<String>] = []
monitor.onChange = { reports.append($0.connected) }
monitor.evaluate()
check("with the standard addresses a VPN that leaves 1.1.1.1 out is not connected", reports.last == [] && recorder.probes.last == .standard)
monitor.setProbe(try! TunnelProbe(addresses: ["9.9.9.9"]))
check("the monitor reports the new addresses", monitor.probe.ipv4 == ["9.9.9.9"])
clock.now += 1
monitor.evaluate()
clock.now += 1
monitor.evaluate()
check("with an address the VPN tunnels, it is connected", reports.last == ["VPN1"] && recorder.probes.last?.ipv4 == ["9.9.9.9"])

if failures > 0 { print("tunnel probe harness: \(failures) FAILURES"); exit(1) }
print("tunnel probe harness: PASS (all checks)")
SWIFT

cat > "$TMP/support.swift" <<'SWIFT'
final class NoGateway: GatewayMACProviding, @unchecked Sendable {
    func currentGatewayMAC() -> String? { nil }
}
SWIFT

xcrun swiftc -sdk "$(xcrun --show-sdk-path)" -target arm64-apple-macos13.0 \
  "$ROOT"/Sources/Shared/*.swift "$TMP/support.swift" "$TMP/main.swift" -lsqlite3 -o "$TMP/run"
"$TMP/run" "$TMP/probes.sqlite"
