import Foundation

/// Hands the helper's authoritative policy to the network extension directly,
/// over the same XPC service the app uses, so a policy change made in the
/// helper (a VPN trigger) reaches the filter while no app is running. The app
/// keeps relaying policy as before; the extension orders both by (epoch,
/// generation).
///
/// It sends the policy on every change. Between changes it only asks the
/// extension which policy it holds (a small status reply) every
/// `checkInterval`, and sends the policy only when that differs from the
/// helper's, as after an extension restart. An extension that cannot be
/// reached (not started yet at boot, being replaced, or refusing the helper)
/// is retried after 1 s, doubling to at most `checkInterval`: a filter with
/// fail-closed and MaximumPolicyAge holds only its recovery list, or a saved
/// policy that may be the wrong profile, until a delivery arrives. Each
/// distinct problem is logged once, not on every attempt.
///
/// Only active while `isEnabled` says so: without a helper-driven feature
/// turned on, the helper never connects to the extension.
final class ExtensionPolicyPusher: @unchecked Sendable {
    static let checkInterval: TimeInterval = 15
    static let firstRetryDelay: TimeInterval = 1

    typealias PolicyIdentity = (epoch: UInt64, generation: UInt64)

    private let queue = DispatchQueue(label: "io.isaaclins.freesnitch.extension-push", qos: .userInitiated)
    private let snapshot: () throws -> Data
    private let current: () -> PolicyIdentity?
    private let isEnabled: () -> Bool
    private var connection: NSXPCConnection?
    private var timer: DispatchSourceTimer?
    private var lastProblem: String?
    private var failures = 0
    private var notBefore = Date.distantPast
    /// What the last check-in learned, for status reports. On `queue`.
    private var link = ExtensionLinkStatus(helperDelivers: false)
    /// Short: the command line waits 3 s for the whole helper status.
    static let statusQueryTimeout: TimeInterval = 1.5
    /// A status query answers repeated status requests (the app polls) for
    /// this long, so they do not each reach the extension.
    static let statusQueryReuse: TimeInterval = 10
    private var lastQuery: (link: ExtensionLinkStatus, at: Date)?

    /// `snapshot` returns the encoded authoritative snapshot, or throws when
    /// the policy cannot be read in full (nothing is sent then). `current`
    /// names the policy that snapshot would carry, without building it.
    init(snapshot: @escaping () throws -> Data,
         current: @escaping () -> PolicyIdentity?,
         isEnabled: @escaping () -> Bool) {
        self.snapshot = snapshot
        self.current = current
        self.isEnabled = isEnabled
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

    /// Sends the current policy now, if enabled. Called on every change.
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

    /// Asks which policy the extension holds and sends ours only if it
    /// differs.
    private func checkLocked() {
        guard enabledLocked(), Date() >= notBefore else { return }
        guard let proxy = proxyLocked() else { return }
        proxy.register { [weak self] _, response in
            let status = try? SharedRuleBridge.decodeStatus(response)
            self?.queue.async {
                guard let self else { return }
                self.noteSuccessLocked()
                let ours = self.current()
                self.link = Self.describe(status, ours: ours, helperDelivers: true)
                guard let ours else { return }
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
            // Usually: no extension running (filter off, not installed), or
            // an extension that does not accept the helper yet.
            self?.queue.async { self?.failedLocked(conn, "not reachable: \(error.localizedDescription)") }
        }) as? ProviderCommunication else {
            note("the XPC proxy could not be created")
            return nil
        }
        return proxy
    }

    private func makeConnection() -> NSXPCConnection {
        let conn = NSXPCConnection(machServiceName: AppConstants.ipcMachServiceName, options: [.privileged])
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
        link.helperDelivers = true
        link.reachable = false
        link.problem = problem
        if link.failingSince == nil { link.failingSince = Date() }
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

    /// The extension as this helper sees it. While the helper delivers
    /// policy that is the last check-in (at most 15 s old); otherwise one
    /// read-only status query is made now, answered within
    /// `statusQueryTimeout`. It never checks in.
    func linkStatus(_ completion: @escaping (ExtensionLinkStatus) -> Void) {
        queue.async { [self] in
            if enabledLocked() {
                var link = self.link
                link.helperDelivers = true
                completion(link)
                return
            }
            if let lastQuery, Date().timeIntervalSince(lastQuery.at) < Self.statusQueryReuse {
                completion(lastQuery.link)
                return
            }
            queryOnceLocked { [weak self] link in
                self?.queue.async { self?.lastQuery = (link, Date()) }
                completion(link)
            }
        }
    }

    private func queryOnceLocked(_ completion: @escaping (ExtensionLinkStatus) -> Void) {
        let conn = NSXPCConnection(machServiceName: AppConstants.ipcMachServiceName, options: [.privileged])
        conn.exportedInterface = NSXPCInterface(with: AppCommunication.self)
        conn.exportedObject = HelperAppCommunication()
        conn.remoteObjectInterface = NSXPCInterface(with: ProviderCommunication.self)
        let lock = NSLock()
        var answered = false
        let started = Date()
        let finish: (ExtensionLinkStatus) -> Void = { link in
            lock.lock()
            let first = !answered
            answered = true
            lock.unlock()
            guard first else { return }
            conn.invalidate()
            completion(link)
        }
        let failed: (String) -> Void = { problem in
            finish(ExtensionLinkStatus(helperDelivers: false, reachable: false, failingSince: started, problem: problem))
        }
        conn.resume()
        guard let proxy = conn.remoteObjectProxyWithErrorHandler({ error in
            failed("not reachable: \(error.localizedDescription)")
        }) as? ProviderCommunication else {
            failed("the XPC proxy could not be created")
            return
        }
        queue.asyncAfter(deadline: .now() + Self.statusQueryTimeout) {
            failed("no answer within \(Int(Self.statusQueryTimeout)) s")
        }
        // readStatus, not register: a status report must not count as a
        // check-in, which would keep a policy fresh under MaximumPolicyAge.
        proxy.readStatus { [weak self] response in
            let status = try? SharedRuleBridge.decodeStatus(response)
            let ours = self?.current()
            finish(Self.describe(status, ours: ours, helperDelivers: false))
        }
    }

    /// A status answer as a link report. An answer ends any run of failures.
    static func describe(_ status: SharedRuleBridge.SnapshotStatus?, ours: PolicyIdentity?,
                         helperDelivers: Bool, now: Date = Date()) -> ExtensionLinkStatus {
        var link = ExtensionLinkStatus(helperDelivers: helperDelivers, reachable: true, lastContact: now)
        guard let status else {
            link.problem = "the extension's answer could not be read"
            return link
        }
        link.snapshotState = status.state.rawValue
        link.ruleCount = status.isReady ? status.ruleCount : nil
        link.generation = status.generation
        if let ours {
            link.policyInSync = status.isReady && status.epoch == ours.epoch && status.generation == ours.generation
        }
        link.extensionVersion = status.extensionVersion
        link.filterInstances = status.filterInstances
        link.failClosed = status.failClosed
        link.onRecoveryList = status.onRecoveryList
        return link
    }

    /// Logged once per distinct problem, not on every attempt.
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
