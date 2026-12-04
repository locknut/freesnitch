#!/usr/bin/env bash
# `freesnitch status` and `doctor` report the network extension as the helper
# reaches it (#234), and two tamper signs: the helper marked disabled in
# launchd, and filters held on their fail-closed recovery list. Built from the
# real CLI, shared and helper sources; nothing here talks to a helper or an
# extension.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-extension-link.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

fail() { echo "extension link status: FAIL: $1"; exit 1; }
IPC="$ROOT/Sources/Shared/IPCConnection.swift"
PUSHER="$ROOT/Sources/Helper/ExtensionPolicyPusher.swift"
SERVICE="$ROOT/Sources/Helper/HelperService.swift"

# A status read must never count as a check-in (MaximumPolicyAge): the
# endpoint's readStatus does not check in, and the helper's one-off status
# query uses readStatus, not register.
endpoint_read="$(awk '/private final class ProviderEndpoint/,0' "$IPC" | awk '/func readStatus\(/,/^    }/')"
[[ -n "$endpoint_read" ]] || fail "the extension endpoint has no readStatus"
grep -q 'checkIn' <<<"$endpoint_read" && fail "readStatus counts as a check-in"
query="$(awk '/private func queryOnceLocked\(/,/^    }/' "$PUSHER")"
grep -q 'proxy.readStatus' <<<"$query" || fail "the helper's status query does not use readStatus"
grep -q 'proxy.register' <<<"$query" && fail "the helper's status query checks in with register"

# The launchd read is bounded and does not hold its lock while it runs.
read_fn="$(awk '/private static func readLaunchdDisabled\(/,/^    }/' "$SERVICE")"
grep -q 'launchdReadTimeout' <<<"$read_fn" && grep -q 'process.terminate()' <<<"$read_fn" \
  || fail "the launchd read has no time limit"
cached_fn="$(awk '/static func launchdDisabled\(\) -> Bool\?/,/^    }/' "$SERVICE")"
grep -q 'defer { launchdDisabledLock.unlock() }' <<<"$cached_fn" && fail "the launchd read holds its lock while it runs"

cat > "$TMP/check.swift" <<'SWIFT'
import Foundation

final class FakeReceiver: PolicyReceiver {
    let state: PolicyReceiverFilterState?
    init(_ state: PolicyReceiverFilterState?) { self.state = state }
    func deliverSnapshot(_ data: Data, from source: IPCConnection.SnapshotSource) -> SharedRuleBridge.SnapshotStatus { .unavailable("") }
    func receiveCheckIn(from source: IPCConnection.SnapshotSource) {}
    func currentSnapshotStatus() -> SharedRuleBridge.SnapshotStatus { .unavailable("") }
    func currentFilterState() -> PolicyReceiverFilterState? { state }
}

final class PlainReceiver: PolicyReceiver {
    func deliverSnapshot(_ data: Data, from source: IPCConnection.SnapshotSource) -> SharedRuleBridge.SnapshotStatus { .unavailable("") }
    func receiveCheckIn(from source: IPCConnection.SnapshotSource) {}
    func currentSnapshotStatus() -> SharedRuleBridge.SnapshotStatus { .unavailable("") }
}

@main
struct Check {
    static func main() {
        var failures: [String] = []
        func expect(_ ok: Bool, _ message: String) { if !ok { failures.append(message) } }

        // launchctl print-disabled
        let label = AppConstants.bundleIdHelper
        let listing = "\tdisabled services = {\n\t\t\"com.apple.ftpd\" => disabled\n\t\t\"\(label)\" => disabled\n\t}\n"
        expect(LaunchdDisabledList.isDisabled(label: label, in: listing) == true, "a disabled helper is not read as disabled")
        expect(LaunchdDisabledList.isDisabled(label: label, in: listing.replacingOccurrences(of: "\"\(label)\" => disabled", with: "\"\(label)\" => enabled")) == false, "an enabled helper is not read as enabled")
        expect(LaunchdDisabledList.isDisabled(label: label, in: "\tdisabled services = {\n\t\t\"\(label)\" => true\n\t}\n") == true, "the older => true form is not read as disabled")
        expect(LaunchdDisabledList.isDisabled(label: label, in: "\tdisabled services = {\n\t\t\"com.apple.ftpd\" => disabled\n\t}\n") == false, "an unlisted helper is not read as enabled")
        expect(LaunchdDisabledList.isDisabled(label: label, in: "\tdisabled services = {\n\t\t\"\(label).other\" => disabled\n\t}\n") == false, "a longer label sharing the prefix counts as the helper")
        expect(LaunchdDisabledList.isDisabled(label: label, in: "") == nil, "empty output is not unknown")

        // The extension describes itself in a status answer.
        var status = SharedRuleBridge.SnapshotStatus.unavailable("x")
        IPCConnection.describeExtension(&status, receivers: [FakeReceiver(.init(failClosed: true, onRecoveryList: false)),
                                                            FakeReceiver(.init(failClosed: true, onRecoveryList: true))], version: "42")
        expect(status.extensionVersion == "42" && status.filterInstances == 2, "version or instance count missing")
        expect(status.failClosed == true && status.onRecoveryList == true, "one instance on its recovery list is not reported")
        var plain = SharedRuleBridge.SnapshotStatus.unavailable("x")
        IPCConnection.describeExtension(&plain, receivers: [PlainReceiver()], version: nil)
        expect(plain.filterInstances == 1 && plain.failClosed == nil && plain.onRecoveryList == nil, "an instance without filter state invents one")
        let decoded = try? SharedRuleBridge.decodeStatus(FreeSnitchWireCodec.encode(status))
        expect(decoded?.onRecoveryList == true && decoded?.filterInstances == 2, "the new fields do not survive the wire")
        let old = try? SharedRuleBridge.decodeStatus(Data(#"{"state":"ready","ruleCount":3}"#.utf8))
        expect(old?.isReady == true && old?.filterInstances == nil, "an older extension's answer no longer decodes")

        // The helper turns an answer into a link report.
        var ready = SharedRuleBridge.SnapshotStatus(state: .ready, ruleCount: 5, generation: 7, epoch: 3)
        ready.failClosed = true; ready.onRecoveryList = false; ready.filterInstances = 2; ready.extensionVersion = "42"
        let inSync = ExtensionPolicyPusher.describe(ready, ours: (epoch: 3, generation: 7), helperDelivers: true)
        expect(inSync.reachable == true && inSync.policyInSync == true && inSync.ruleCount == 5, "an in-sync answer is not reported as such")
        expect(inSync.failingSince == nil, "an answer keeps a failure run")
        let behind = ExtensionPolicyPusher.describe(ready, ours: (epoch: 3, generation: 8), helperDelivers: true)
        expect(behind.policyInSync == false, "an older generation reads as in sync")
        var saved = ready; saved.epoch = nil
        expect(ExtensionPolicyPusher.describe(saved, ours: (epoch: 3, generation: 7), helperDelivers: true).policyInSync == false,
               "a saved startup policy reads as the helper's live policy")

        // Status lines.
        let line = CLIRunner.extensionLinkLine(inSync)
        expect(line.contains("reachable") && line.contains("build 42") && line.contains("2 filters running") && line.contains("policy in sync") && line.contains("fail-closed: on"),
               "reachable line incomplete: \(line)")
        var recovery = inSync; recovery.onRecoveryList = true
        expect(CLIRunner.extensionLinkLine(recovery).contains("RECOVERY LIST"), "recovery list not shown")
        let now = Date()
        let brief = ExtensionLinkStatus(helperDelivers: true, reachable: false, failingSince: now.addingTimeInterval(-5), problem: "not reachable: x")
        expect(CLIRunner.extensionLinkLine(brief, now: now).contains("NOT reachable for 5 s") && !CLIRunner.extensionLinkLine(brief, now: now).contains("restart"),
               "a brief failure advises a restart: \(CLIRunner.extensionLinkLine(brief, now: now))")
        let dotted = ExtensionLinkStatus(helperDelivers: true, reachable: false, failingSince: now, problem: "not reachable: Couldn’t communicate.")
        expect(!CLIRunner.extensionLinkLine(dotted, now: now).contains(".."), "a problem ending in a period doubles it")
        let long = ExtensionLinkStatus(helperDelivers: true, reachable: false, failingSince: now.addingTimeInterval(-120), problem: "not reachable: x")
        expect(long.persistentlyUnreachable(now: now) && CLIRunner.extensionLinkLine(long, now: now).contains("restart the Mac"),
               "a persistent failure does not advise a restart")
        expect(CLIRunner.extensionLinkLine(nil).contains("unknown"), "no link is not unknown")
        expect(CLIRunner.launchdLine(true).contains("sudo launchctl enable system/\(label)"), "disabled helper line lacks the undo command")

        // Doctor tamper findings.
        func helperStatus(link: ExtensionLinkStatus?, disabled: Bool?) -> HelperStatus {
            HelperStatus(version: "t", running: true, pfctlActive: false, dnsProxyActive: false, dnsProxyPort: 53,
                         activeRules: 0, blockedToday: 0, extensionLink: link, launchdDisabled: disabled)
        }
        var findings: [DoctorFinding] = []
        CLIRunner.appendTamperFindings(findings: &findings, status: helperStatus(link: recovery, disabled: true))
        expect(findings.contains { $0.id == "helper_launchd" && $0.state == "problem" }, "a disabled helper is not a problem")
        expect(findings.contains { $0.id == "extension_fail_closed" && $0.state == "problem" }, "a recovery list is not a problem")
        findings = []
        CLIRunner.appendTamperFindings(findings: &findings, status: helperStatus(link: inSync, disabled: false))
        expect(findings.isEmpty, "a healthy helper and extension produce findings: \(findings.map(\.id))")

        if failures.isEmpty {
            print("extension link status: PASS")
        } else {
            failures.forEach { print("extension link status: FAIL: \($0)") }
            exit(1)
        }
    }
}
SWIFT

# shellcheck disable=SC2046
xcrun swiftc -parse-as-library -o "$TMP/run" \
  $(ls "$ROOT"/Sources/CLI/*.swift | grep -v '/CLIEntry.swift$') \
  "$ROOT"/Sources/Shared/*.swift "$ROOT/Sources/Helper/ExtensionPolicyPusher.swift" "$TMP/check.swift"
"$TMP/run"
