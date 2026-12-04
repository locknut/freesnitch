#!/usr/bin/env bash
# The helper's direct policy delivery to the network extension. The delivery
# itself needs a running, approved extension, so this pins the invariants
# that keep it narrow, and proves the firewall safety audit enforces them:
# each mutation below must make the audit fail.
#  - the helper is accepted only under its own code requirement, and every
#    other peer still needs the GUI's;
#  - the helper (like the CLI) never becomes the connection alerts go to;
#  - a snapshot's sender is fixed when its connection is accepted;
#  - only policy the app delivered (and saved for the next start) moves the
#    extension's watermark, so a helper delivery cannot make the next start
#    refuse the saved policy and fail open;
#  - the helper delivers policy only while a helper-driven feature is on.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-helper-push.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT
fail() { printf 'helper policy push: FAIL: %s\n' "$*" >&2; exit 1; }
pass() { printf 'helper policy push: PASS: %s\n' "$*"; }

HELPER="$ROOT/Sources/Helper/HelperService.swift"
PUSHER="$ROOT/Sources/Helper/ExtensionPolicyPusher.swift"
PROVIDER="$ROOT/Sources/NetExt/FilterDataProvider.swift"

bash "$ROOT/Scripts/audit_firewall_safety.sh" >/dev/null 2>&1 || fail "the firewall safety audit fails on the clean tree"
pass "the firewall safety audit passes on the clean tree"

grep -Fq 'isEnabled: { [weak self] in self?.helperDeliversPolicy() ?? false })' "$HELPER" \
  || fail "the helper delivers policy without a feature that needs it"
pass "the helper delivers policy only while a helper-driven feature is on"

grep -Fq 'if source == .app { snapshotStatus = status }' "$PROVIDER" \
  || fail "a refused helper delivery replaces the status the app acts on"
if grep -Fq 'liveSnapshotFromHelper' "$PROVIDER"; then
  fail "an older app relay is again reported as accepted, which can hide a rollback"
fi
pass "a refused helper delivery is not shown to the app; no refusal is reported as accepted"

mutate() { # <label> <file> <old> <new>
  local label="$1" file="$2" old="$3" new="$4" tree="$TMP/$1"
  mkdir -p "$tree"
  cp -R "$ROOT/Sources" "$ROOT/Scripts" "$tree/"
  cp "$ROOT/project.yml" "$ROOT/project-netext.yml" "$tree/"
  python3 - "$tree/$file" "$old" "$new" <<'PY'
import pathlib, sys
path = pathlib.Path(sys.argv[1]); text = path.read_text()
if sys.argv[2] not in text:
    raise SystemExit(f"mutation target not found in {path}")
path.write_text(text.replace(sys.argv[2], sys.argv[3]))
PY
  if bash "$tree/Scripts/audit_firewall_safety.sh" >/dev/null 2>&1; then
    fail "mutation $label: the audit still passes"
  fi
  pass "mutation $label is caught by the audit"
}

mutate accept-every-peer Sources/Shared/IPCConnection.swift \
  'let fromHelper = XPCPeerValidator.isTrustedHelper(newConnection)' 'let fromHelper = true'
mutate helper-skips-own-requirement Sources/Shared/XPCPeerValidator.swift \
  'trustedPeer(connection, requirement: requirement(for: [AppConstants.bundleIdHelper]))' 'true'
mutate helper-answers-alerts Sources/Shared/IPCConnection.swift \
  'if !fromHelper && !XPCPeerValidator.isCLI(newConnection) {' 'if !XPCPeerValidator.isCLI(newConnection) {'
mutate any-peer-is-helper Sources/Shared/IPCConnection.swift \
  'newConnection.exportedObject = ProviderEndpoint(owner: self, source: fromHelper ? .helper : .app)' \
  'newConnection.exportedObject = ProviderEndpoint(owner: self, source: .helper)'
mutate helper-moves-watermark Sources/NetExt/FilterDataProvider.swift \
  'if decision == .accepted, source == .app { recordLiveWatermark(accepted) }' \
  'if decision == .accepted { recordLiveWatermark(accepted) }'
mutate helper-in-shared-peer-list Sources/Shared/XPCPeerValidator.swift \
  '        AppConstants.bundleIdCLI
    ]' '        AppConstants.bundleIdCLI,
        AppConstants.bundleIdHelper
    ]'

# Behaviour: the real pusher against an in-process extension stand-in.
cat > "$TMP/main.swift" <<'SWIFT'
import Foundation

final class FakeExtension: NSObject, ProviderCommunication, NSXPCListenerDelegate, @unchecked Sendable {
    let lock = NSLock()
    var held: (UInt64, UInt64)?
    var checks = 0
    var deliveries: [Data] = []
    var refuseUntil = Date.distantPast
    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection c: NSXPCConnection) -> Bool {
        if Date() < refuseUntil { return false }
        c.exportedInterface = NSXPCInterface(with: ProviderCommunication.self)
        c.exportedObject = self
        c.resume()
        return true
    }
    func status() -> Data {
        let s: SharedRuleBridge.SnapshotStatus = held.map {
            SharedRuleBridge.SnapshotStatus(state: .ready, ruleCount: 1, generation: $0.1, epoch: $0.0)
        } ?? .unavailable("restarted")
        return try! SharedRuleBridge.encode(s)
    }
    func register(_ reply: @escaping (Bool, Data) -> Void) {
        lock.lock(); checks += 1; let d = status(); lock.unlock(); reply(true, d)
    }
    func readStatus(_ reply: @escaping (Data) -> Void) {
        lock.lock(); let d = status(); lock.unlock(); reply(d)
    }
    func updateSnapshot(snapshotJSON: Data, completionHandler: @escaping (Data) -> Void) {
        lock.lock(); deliveries.append(snapshotJSON); held = (7, 3); let d = status(); lock.unlock()
        completionHandler(d)
    }
    var counts: (Int, Int) { lock.lock(); defer { lock.unlock() }; return (checks, deliveries.count) }
}

var failures = 0
func check(_ name: String, _ ok: Bool) {
    print("helper policy push harness: \(ok ? "PASS" : "FAIL"): \(name)")
    if !ok { failures += 1 }
}
func settle(_ seconds: Double) { RunLoop.current.run(until: Date().addingTimeInterval(seconds)) }
/// The first check comes 2 s after start, with up to 2 s leeway.
func awaitCheck(_ ext: FakeExtension) {
    let end = Date().addingTimeInterval(8)
    while ext.counts.0 == 0, Date() < end { settle(0.1) }
    settle(1)
}
let policy = Data("{\"policy\":1}".utf8)

func pusher(_ ext: FakeExtension, enabled: Bool, readable: Bool = true) -> ExtensionPolicyPusher {
    let listener = NSXPCListener.anonymous()
    listener.delegate = ext
    listener.resume()
    return ExtensionPolicyPusher(
        snapshot: { if readable { return policy }; throw CocoaError(.fileReadCorruptFile) },
        current: { (epoch: 7, generation: 3) },
        isEnabled: { enabled },
        connect: { NSXPCConnection(listenerEndpoint: listener.endpoint) })
}

// Off: no feature needs it, so nothing reaches the extension.
let off = FakeExtension()
let p0 = pusher(off, enabled: false)
p0.start(); p0.push(); settle(5)
check("while off, the helper neither checks nor delivers", off.counts == (0, 0))

// A change is delivered at once.
let ext = FakeExtension()
let p1 = pusher(ext, enabled: true)
p1.push(); settle(1)
check("a policy change is delivered", ext.deliveries == [policy])

// Between changes the helper only checks while the extension holds its policy.
p1.start(); awaitCheck(ext)
check("the extension holds the policy: one check, no resend", ext.counts == (1, 1))

// An extension that restarted without it gets the policy at the next check.
let restarted = FakeExtension()
let p2 = pusher(restarted, enabled: true)
p2.start(); awaitCheck(restarted)
check("an extension without the policy gets it at the next check", restarted.counts == (1, 1))

// A policy that can't be read in full is never sent.
let unread = FakeExtension()
let p3 = pusher(unread, enabled: true, readable: false)
p3.push(); settle(1)
check("an unreadable policy is not sent", unread.counts.1 == 0)

// An extension not reachable yet (starting at boot) gets the policy within
// seconds of coming up, not at the next 15 s check.
let late = FakeExtension()
late.refuseUntil = Date().addingTimeInterval(4)
let p4 = pusher(late, enabled: true)
p4.start()
let deadline = Date().addingTimeInterval(9)
while late.counts.1 == 0, Date() < deadline { settle(0.1) }
check("an extension that comes up late gets the policy within seconds", late.counts.1 == 1)

if failures > 0 { exit(1) }
SWIFT
xcrun swiftc -sdk "$(xcrun --show-sdk-path)" -target arm64-apple-macos13.0 \
  "$ROOT"/Sources/Shared/*.swift "$PUSHER" "$TMP/main.swift" -o "$TMP/run"
"$TMP/run" || fail "the helper's policy delivery behaves differently"

printf 'helper policy push: PASS\n'
