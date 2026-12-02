import Foundation

/// Delivers the helper's policy to the network extension, so a change made in
/// the helper (a VPN trigger) reaches the filter while no app is running. The
/// extension orders app and helper deliveries by (epoch, generation).
///
/// Between changes it only asks which policy the extension holds, and resends
/// when that differs, as after an extension restart. An unreachable extension
/// is retried after 1 s, doubling to at most `checkInterval`: a filter with
/// fail-closed and MaximumPolicyAge holds only its recovery list until a
/// delivery arrives.
final class ExtensionPolicyPusher: @unchecked Sendable {
    static let checkInterval: TimeInterval = 15
    static let firstRetryDelay: TimeInterval = 1

    typealias PolicyIdentity = (epoch: UInt64, generation: UInt64)

    private let queue = DispatchQueue(label: "io.isaaclins.freesnitch.extension-push", qos: .userInitiated)
    private let snapshot: () throws -> Data
    private let current: () -> PolicyIdentity?
    private let isEnabled: () -> Bool
    private let connect: () -> NSXPCConnection
    private var connection: NSXPCConnection?
    private var timer: DispatchSourceTimer?
    private var lastProblem: String?
    private var failures = 0
    private var notBefore = Date.distantPast

    /// `snapshot` throws when the policy can't be read in full, so nothing
    /// partial is sent.
    init(snapshot: @escaping () throws -> Data,
         current: @escaping () -> PolicyIdentity?,
         isEnabled: @escaping () -> Bool,
         connect: @escaping () -> NSXPCConnection = {
             NSXPCConnection(machServiceName: AppConstants.ipcMachServiceName, options: [.privileged])
         }) {
        self.snapshot = snapshot
        self.current = current
        self.isEnabled = isEnabled
        self.connect = connect
    }

    func start() {
        queue.async { [self] in
            let timer = DispatchSource.makeTimerSource(queue: queue)
            timer.schedule(deadline: .now() + 2, repeating: Self.checkInterval, leeway: .seconds(2))
            timer.setEventHandler { [weak self] in self?.checkLocked() }
            timer.resume()
            self.timer = timer
        }
    }

    func push() {
        queue.async { [weak self] in
            guard let self, self.enabledLocked(), Date() >= self.notBefore else { return }
            self.sendLocked()
        }
    }

    private func enabledLocked() -> Bool {
        guard isEnabled() else {
            connection?.invalidate()
            connection = nil
            return false
        }
        return true
    }

    private func checkLocked() {
        guard enabledLocked(), Date() >= notBefore else { return }
        guard let proxy = proxyLocked() else { return }
        proxy.register { [weak self] _, response in
            let status = try? SharedRuleBridge.decodeStatus(response)
            self?.queue.async {
                guard let self else { return }
                self.noteSuccessLocked()
                guard let ours = self.current() else { return }
                if let status, status.isReady, status.epoch == ours.epoch, status.generation == ours.generation { return }
                self.sendLocked()
            }
        }
    }

    private func sendLocked() {
        let data: Data
        do { data = try snapshot() } catch {
            note("the policy could not be read, so none was sent: \(error.localizedDescription)")
            return
        }
        guard let proxy = proxyLocked() else { return }
        proxy.updateSnapshot(snapshotJSON: data) { [weak self] response in
            let status = try? SharedRuleBridge.decodeStatus(response)
            self?.queue.async {
                guard let self else { return }
                self.noteSuccessLocked()
                if let status, status.isReady {
                    self.clearProblem()
                } else if status?.rejection == .olderGeneration {
                    // The app delivered a newer policy meanwhile; the next
                    // check compares again.
                    return
                } else {
                    self.note("the extension did not accept the policy: \(status?.message ?? "unreadable acknowledgement")")
                }
            }
        }
    }

    private func proxyLocked() -> ProviderCommunication? {
        let conn = connection ?? makeConnection()
        guard let proxy = conn.remoteObjectProxyWithErrorHandler({ [weak self] error in
            self?.queue.async { self?.failedLocked(conn, "not reachable: \(error.localizedDescription)") }
        }) as? ProviderCommunication else {
            note("the XPC proxy could not be created")
            return nil
        }
        return proxy
    }

    private func makeConnection() -> NSXPCConnection {
        let conn = connect()
        conn.exportedInterface = NSXPCInterface(with: AppCommunication.self)
        conn.exportedObject = HelperAppCommunication()
        conn.remoteObjectInterface = NSXPCInterface(with: ProviderCommunication.self)
        conn.invalidationHandler = { [weak self, weak conn] in
            self?.queue.async { self?.dropConnection(conn) }
        }
        conn.interruptionHandler = { [weak self, weak conn] in
            // The extension process went away. Its replacement starts without
            // a live policy; check it as soon as it can answer.
            self?.queue.asyncAfter(deadline: .now() + 1) {
                self?.dropConnection(conn)
                self?.checkLocked()
            }
        }
        conn.resume()
        connection = conn
        return conn
    }

    private func dropConnection(_ conn: NSXPCConnection?) {
        if let conn, conn === connection {
            connection = nil
            conn.invalidate()
        }
    }

    private func failedLocked(_ conn: NSXPCConnection, _ problem: String) {
        dropConnection(conn)
        failures += 1
        let delay = min(Self.checkInterval, Self.firstRetryDelay * pow(2, Double(min(failures - 1, 10))))
        notBefore = Date().addingTimeInterval(delay)
        note(problem + " (next attempt in \(Int(delay)) s)")
        // Retry when the delay ends rather than at the next timer tick, so an
        // extension that comes up a moment later gets the policy at once.
        // Several failures in a row schedule several retries; each one
        // still waits for `notBefore`, and a later success clears it.
        queue.asyncAfter(deadline: .now() + delay) { [weak self] in self?.checkLocked() }
    }

    private func noteSuccessLocked() {
        failures = 0
        notBefore = .distantPast
    }

    private func note(_ problem: String) {
        let key = problem.components(separatedBy: " (next attempt").first ?? problem
        guard key != lastProblem else { return }
        lastProblem = key
        PSLog.info(PSLog.helper, "Policy delivery to the network extension: \(problem)")
    }

    private func clearProblem() {
        if lastProblem != nil {
            PSLog.info(PSLog.helper, "Policy delivery to the network extension works again.")
        }
        lastProblem = nil
    }
}

/// The extension never makes the helper its alert connection, so this is
/// never asked. If it ever were, the answer is the extension's own default
/// for an unanswered flow.
private final class HelperAppCommunication: NSObject, AppCommunication {
    func promptUser(flowJSON: Data, responseHandler: @escaping (Bool, Bool) -> Void) {
        responseHandler(true, false)
    }
}
