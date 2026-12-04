#!/usr/bin/env bash
# Checks that every running filter provider instance receives every policy
# delivery and check-in. macOS starts one provider per enabled filter
# configuration in the same extension process (the app's own and an
# MDM-owned one, for example), and a flow must pass all of them. With a
# single callback, the instance that started last took every delivery, and an
# earlier one with fail-closed and MaximumPolicyAge expired into the recovery
# list while the helper kept delivering.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-multi-filter.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT
FILTER="$ROOT/Sources/NetExt/FilterDataProvider.swift"
IPC="$ROOT/Sources/Shared/IPCConnection.swift"

fail() { printf 'multiple filter instances: FAIL: %s\n' "$*" >&2; exit 1; }
pass() { printf 'multiple filter instances: PASS: %s\n' "$*"; }

# Static: each provider registers itself for its lifetime, and no
# last-writer-wins callback is left.
grep -Fq 'IPCConnection.shared.addPolicyReceiver(self)' "$FILTER" || fail "the provider no longer registers itself"
grep -Fq 'IPCConnection.shared.removePolicyReceiver(self)' "$FILTER" || fail "the provider no longer unregisters itself on stop"
grep -Eq 'IPCConnection\.shared\.(onSnapshot|onCheckIn|snapshotStatus) *=' "$FILTER" \
  && fail "a single policy callback is set again, so only the last instance would receive policy"
grep -Fq 'guard listener == nil else { return }' "$IPC" || fail "a second instance would start a second listener"
pass "every provider instance registers for deliveries; one listener per process"

# The listener can fail to register without any callback (the extension being
# replaced still holds the name). It is checked from this process and
# recreated with backoff until the check reaches it.
grep -Fq 'scheduleListenerProbeLocked(after: Self.firstProbeDelay)' "$IPC" || fail "the listener is no longer checked after it starts"
grep -Fq 'if newConnection.processIdentifier == getpid() {' "$IPC" || fail "the listener check no longer recognises its own connection"
probe_branch="$(awk '/if newConnection.processIdentifier == getpid\(\) \{/{f=1} f{print} f&&/^        }$/{exit}' "$IPC")"
grep -Fq 'return false' <<<"$probe_branch" || fail "the listener's own check connection is accepted instead of refused"
grep -Fq 'createListenerLocked()' <<<"$(awk '/private func finishListenerProbeLocked/{f=1} f{print} f&&/^    }$/{exit}' "$IPC")" \
  || fail "a listener that was not reached is no longer registered again"
grep -Fq 'min(listenerRetryDelay * 2, Self.maximumListenerRetryDelay)' "$IPC" || fail "the listener retry no longer backs off"
pass "an unregistered listener is detected from this process and registered again with backoff"

# A saved startup policy is not reported as delivered, so the helper sends it
# live and its check-ins then keep it fresh.
grep -Fq 'if snapshotOrigin != .live, status.state == .ready { status.epoch = nil }' "$FILTER" \
  || fail "a saved startup policy is reported as delivered, so the helper would not resend and it could expire into fail-closed"
pass "a policy only loaded from the saved startup policy makes the helper deliver it live"

cat > "$TMP/main.swift" <<'SWIFT'
import Foundation

var failures = 0
func check(_ name: String, _ condition: Bool) {
    print("multiple filter instances harness: \(condition ? "PASS" : "FAIL"): \(name)")
    if !condition { failures += 1 }
}
typealias Status = SharedRuleBridge.SnapshotStatus
func ready(_ epoch: UInt64, _ generation: UInt64) -> Status {
    Status(state: .ready, ruleCount: 1, generation: generation, epoch: epoch)
}

final class FakeProvider: PolicyReceiver {
    var deliveries = 0
    var checkIns = 0
    var status: Status
    init(_ status: Status) { self.status = status }
    func deliverSnapshot(_ data: Data, from source: IPCConnection.SnapshotSource) -> Status {
        deliveries += 1
        status = ready(2, 9)
        return status
    }
    func receiveCheckIn(from source: IPCConnection.SnapshotSource) { checkIns += 1 }
    func currentSnapshotStatus() -> Status { status }
}

// 1. Combining statuses.
check("no instance gives no status", IPCConnection.combinedStatus([]) == nil)
check("an instance without policy wins over a ready one",
      IPCConnection.combinedStatus([ready(2, 9), .unavailable("none")])?.state == .unavailable)
check("the oldest policy wins among ready ones",
      IPCConnection.combinedStatus([ready(2, 9), ready(2, 5)]) == ready(2, 5))
check("an older session wins over a higher generation",
      IPCConnection.combinedStatus([ready(2, 1), ready(1, 50)]) == ready(1, 50))
check("agreeing instances report that policy", IPCConnection.combinedStatus([ready(2, 9), ready(2, 9)]) == ready(2, 9))

// 2. Deliveries reach every instance.
let ipc = IPCConnection.shared
let first = FakeProvider(ready(2, 9))
let second = FakeProvider(.unavailable("just started"))
ipc.addPolicyReceiver(first)
ipc.addPolicyReceiver(second)

var registered: Status?
ipc.register { _, data in registered = try? SharedRuleBridge.decodeStatus(data) }
check("registration reports the instance that has no policy yet, so the sender resends",
      registered?.state == .unavailable)

var reply: Status?
ipc.updateSnapshot(snapshotJSON: Data("{}".utf8)) { data in reply = try? SharedRuleBridge.decodeStatus(data) }
check("a delivery reaches the first instance", first.deliveries == 1)
check("a delivery reaches the instance that started later", second.deliveries == 1)
check("the reply is ready once both hold the policy", reply == ready(2, 9))

// 3. A stopped instance no longer receives anything; a released one is dropped.
ipc.removePolicyReceiver(first)
ipc.updateSnapshot(snapshotJSON: Data("{}".utf8)) { _ in }
check("a stopped instance receives nothing more", first.deliveries == 1 && second.deliveries == 2)
do {
    let transient = FakeProvider(.unavailable("x"))
    ipc.addPolicyReceiver(transient)
}
ipc.register { _, data in registered = try? SharedRuleBridge.decodeStatus(data) }
check("a released instance is not kept or reported", registered?.state == .ready && registered?.epoch == 2 && registered?.generation == 9 && registered?.filterInstances == 1)
ipc.removePolicyReceiver(second)
ipc.register { _, data in registered = try? SharedRuleBridge.decodeStatus(data) }
check("with no instance running, registration reports no policy", registered?.state == .unavailable)

if failures > 0 { print("multiple filter instances harness: \(failures) FAILURES"); exit(1) }
print("multiple filter instances harness: PASS (all checks)")
SWIFT

xcrun swiftc -sdk "$(xcrun --show-sdk-path)" -target arm64-apple-macos13.0 \
  "$ROOT"/Sources/Shared/*.swift "$TMP/main.swift" -o "$TMP/run"
"$TMP/run"
