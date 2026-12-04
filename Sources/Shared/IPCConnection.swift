import Foundation

/// Implemented by the GUI app; called by the system extension when a flow needs
/// an interactive decision. `responseHandler(allow, remember)`.
@objc public protocol AppCommunication {
    func promptUser(flowJSON: Data, responseHandler: @escaping (Bool, Bool) -> Void)
    @objc optional func recordObservationBatch(observationBatch: Data, responseHandler: @escaping (Bool) -> Void)
}

/// Implemented by the system extension; called by the app to establish the link
/// and to hand over the active rule set.
@objc public protocol ProviderCommunication {
    func register(_ completionHandler: @escaping (Bool, Data) -> Void)
    /// The app pushes mode and rules here. The app group container cannot be
    /// used for this: the extension runs as root, so its container resolves to
    /// /var/root/Library/Group Containers while the app writes to the user's
    /// home, and the two never meet.
    func updateSnapshot(snapshotJSON: Data, completionHandler: @escaping (Data) -> Void)
    /// The same answer as `register`, for status reports only: it never
    /// counts as a check-in, so reading status cannot keep a policy fresh
    /// (MaximumPolicyAge). An older extension does not answer it.
    func readStatus(_ completionHandler: @escaping (Data) -> Void)
}

/// Extension side: one running filter provider instance (see
/// `IPCConnection.addPolicyReceiver`).
public protocol PolicyReceiver: AnyObject {
    /// A peer handed over a rule set. Returns this instance's resulting status.
    func deliverSnapshot(_ data: Data, from source: IPCConnection.SnapshotSource) -> SharedRuleBridge.SnapshotStatus
    /// A peer asked which policy is in force (`register`). The helper does
    /// this between changes instead of resending its policy.
    func receiveCheckIn(from source: IPCConnection.SnapshotSource)
    /// This instance's current status, for registration.
    func currentSnapshotStatus() -> SharedRuleBridge.SnapshotStatus
    /// Fail-closed state of this instance, for status reports. Nil when the
    /// instance does not know (the default).
    func currentFilterState() -> PolicyReceiverFilterState?
}

public struct PolicyReceiverFilterState: Sendable, Equatable {
    /// Fail-closed is configured on this filter.
    public var failClosed: Bool
    /// This filter is judging flows by its recovery list only: no policy,
    /// or one older than its maximum policy age.
    public var onRecoveryList: Bool
    public init(failClosed: Bool, onRecoveryList: Bool) {
        self.failClosed = failClosed
        self.onRecoveryList = onRecoveryList
    }
}

public extension PolicyReceiver {
    func currentFilterState() -> PolicyReceiverFilterState? { nil }
}

private final class WeakPolicyReceiver {
    weak var receiver: PolicyReceiver?
    init(_ receiver: PolicyReceiver) { self.receiver = receiver }
}

/// App <-> Network System Extension XPC, modelled on Apple's "SimpleFirewall"
/// sample. The extension vends an `NSXPCListener` on a mach service whose name
/// is prefixed by the team identifier / app group; the app connects to it. The
/// extension then calls back into the app (`promptUser`) over the same
/// connection to drive the connection-alert UI.
public final class IPCConnection: NSObject, @unchecked Sendable {
    public static let shared = IPCConnection()

    /// Guarded by `listenerQueue`, as are the probe and retry state below.
    private var listener: NSXPCListener?
    private let listenerQueue = DispatchQueue(label: "io.isaaclins.freesnitch.ipc-listener")
    private var listenerProbeToken: UInt64 = 0
    private var listenerRetryDelay: TimeInterval = IPCConnection.firstProbeDelay * 2
    /// Set from the XPC queue when this process's own probe arrived.
    private var selfProbeReached = false
    private let probeLock = NSLock()
    private var currentConnection: NSXPCConnection?
    private let connectionLock = NSLock()
    private weak var delegate: AppCommunication?
    /// Who handed over a snapshot. The extension treats both as the same
    /// helper-owned policy; the source only decides how a race between them
    /// is reported (see `FilterDataProvider.receiveSnapshot`).
    public enum SnapshotSource: Sendable {
        case app
        case helper
    }

    /// Extension side: every running filter provider. macOS starts one
    /// provider instance per enabled filter configuration, all in this one
    /// process (for example the app's own configuration and an MDM-owned
    /// one), and a flow must pass every one of them. Each instance therefore
    /// receives every policy delivery and check-in. A single callback, set by
    /// whichever instance started last, left an earlier instance without
    /// policy, so its MaximumPolicyAge expired into fail-closed while the
    /// helper kept delivering.
    private var receivers: [ObjectIdentifier: WeakPolicyReceiver] = [:]
    private let receiverLock = NSLock()

    /// App side: the connection made by `register` was interrupted or
    /// invalidated, so the extension can no longer reach the app and rules no
    /// longer reach the extension until the app registers again (#212). Not
    /// called for a connection a newer `register` already replaced. Runs on
    /// an XPC queue.
    public var onAppConnectionLost: (() -> Void)?

    private override init() { super.init() }

    private static func encodeStatus(_ status: SharedRuleBridge.SnapshotStatus) -> Data {
        (try? SharedRuleBridge.encode(status)) ?? Data()
    }

    private static func decodeStatus(_ data: Data) -> SharedRuleBridge.SnapshotStatus {
        (try? SharedRuleBridge.decodeStatus(data))
            ?? .unavailable(String(localized: "Network extension returned an unreadable snapshot status."))
    }

    private static func unavailableStatus(_ detail: String) -> SharedRuleBridge.SnapshotStatus {
        .unavailable(String(localized: "\(detail) No rule snapshot was delivered; filtering remains fail-open."))
    }

    // MARK: - Extension side

    /// Called from the provider's `startFilter`. Vends the mach service the app
    /// and the helper connect to, once per process: a second provider instance
    /// (a second filter configuration) shares it.
    ///
    /// Registering the service can fail without any callback, for example
    /// with "Operation not permitted" while the extension being replaced
    /// still holds the name. Nothing could then deliver policy, and a filter
    /// with fail-closed and MaximumPolicyAge expired into the recovery list.
    /// So the listener is checked by connecting to it from this process, and
    /// recreated with a growing delay until that connection arrives.
    public func startListener() {
        listenerQueue.async { [self] in
            guard listener == nil else { return }
            createListenerLocked()
            scheduleListenerProbeLocked(after: Self.firstProbeDelay)
        }
    }

    static let firstProbeDelay: TimeInterval = 1
    static let maximumListenerRetryDelay: TimeInterval = 60

    private func createListenerLocked() {
        listener?.invalidate()
        let newListener = NSXPCListener(machServiceName: AppConstants.ipcMachServiceName)
        newListener.delegate = self
        newListener.resume()
        listener = newListener
    }

    private func scheduleListenerProbeLocked(after delay: TimeInterval) {
        listenerQueue.asyncAfter(deadline: .now() + delay) { [self] in probeListenerLocked() }
    }

    /// Connects to the service from this process. `shouldAcceptNewConnection`
    /// notes the arrival and refuses it, so only reaching this process's own
    /// listener counts: a failed lookup, or a lookup answered by another
    /// process, leaves the note unset.
    private func probeListenerLocked() {
        probeLock.lock()
        selfProbeReached = false
        probeLock.unlock()
        listenerProbeToken &+= 1
        let token = listenerProbeToken
        let probe = NSXPCConnection(machServiceName: AppConstants.ipcMachServiceName, options: [.privileged])
        probe.remoteObjectInterface = NSXPCInterface(with: ProviderCommunication.self)
        let finish: () -> Void = { [weak self] in
            self?.listenerQueue.async { self?.finishListenerProbeLocked(token: token, probe: probe) }
        }
        probe.invalidationHandler = finish
        probe.resume()
        let proxy = probe.remoteObjectProxyWithErrorHandler { _ in finish() } as? ProviderCommunication
        proxy?.register { _, _ in finish() }
        listenerQueue.asyncAfter(deadline: .now() + 5) { [weak self] in
            self?.finishListenerProbeLocked(token: token, probe: probe)
        }
    }

    private func finishListenerProbeLocked(token: UInt64, probe: NSXPCConnection) {
        guard token == listenerProbeToken else { return }
        listenerProbeToken &+= 1
        probe.invalidate()
        probeLock.lock()
        let reached = selfProbeReached
        probeLock.unlock()
        if reached {
            if listenerRetryDelay > Self.firstProbeDelay * 2 {
                PSLog.info(PSLog.netext, "the network extension's XPC service is registered; the app and the helper can deliver policy again")
            }
            listenerRetryDelay = Self.firstProbeDelay * 2
            return
        }
        PSLog.error(PSLog.netext, "the network extension's XPC service is not reachable, so no policy can be delivered; registering it again in \(public: Int(listenerRetryDelay)) s")
        let delay = listenerRetryDelay
        listenerRetryDelay = min(listenerRetryDelay * 2, Self.maximumListenerRetryDelay)
        listenerQueue.asyncAfter(deadline: .now() + delay) { [self] in
            createListenerLocked()
            scheduleListenerProbeLocked(after: Self.firstProbeDelay)
        }
    }

    /// Called from the provider's `startFilter`, before it can be reached.
    public func addPolicyReceiver(_ receiver: PolicyReceiver) {
        receiverLock.lock()
        receivers[ObjectIdentifier(receiver)] = WeakPolicyReceiver(receiver)
        receiverLock.unlock()
    }

    /// Called from the provider's `stopFilter`.
    public func removePolicyReceiver(_ receiver: PolicyReceiver) {
        receiverLock.lock()
        receivers[ObjectIdentifier(receiver)] = nil
        receiverLock.unlock()
    }

    private func liveReceivers() -> [PolicyReceiver] {
        receiverLock.lock()
        defer { receiverLock.unlock() }
        receivers = receivers.filter { $0.value.receiver != nil }
        return receivers.values.compactMap(\.receiver)
    }

    fileprivate func checkIn(from source: SnapshotSource) {
        for receiver in liveReceivers() { receiver.receiveCheckIn(from: source) }
    }

    /// The one status a sender sees for all provider instances: the first
    /// one not ready, otherwise the oldest policy held. A sender that resends
    /// whenever the reply differs from its own policy then also reaches an
    /// instance that started after its last delivery. Nil when no instance
    /// is running.
    public static func combinedStatus(_ statuses: [SharedRuleBridge.SnapshotStatus]) -> SharedRuleBridge.SnapshotStatus? {
        if let notReady = statuses.first(where: { $0.state != .ready }) { return notReady }
        return statuses.min { ($0.epoch ?? 0, $0.generation ?? 0) < ($1.epoch ?? 0, $1.generation ?? 0) }
    }

    /// Called from the provider to ask the app about a flow. Returns false if no
    /// app is currently connected (caller should then fail open).
    @discardableResult
    public func promptUser(flowJSON: Data, responseHandler: @escaping (Bool, Bool) -> Void) -> Bool {
        guard let connection = connectionSnapshot() else { return false }
        guard let proxy = connection.remoteObjectProxyWithErrorHandler({ [weak self, weak connection] _ in
            self?.clearCurrentConnection(connection)
        }) as? AppCommunication else {
            return false
        }
        proxy.promptUser(flowJSON: flowJSON, responseHandler: responseHandler)
        return true
    }

    /// Extension side: hand a bounded observation batch to the connected GUI.
    /// A missing GUI or transport error drops the batch. The extension never
    /// waits for the acknowledgement and never retries an individual flow.
    @discardableResult
    public func sendObservationBatch(_ data: Data) -> Bool {
        guard data.count <= InsightsLimits.maxBatchBytes else { return false }
        guard let connection = connectionSnapshot(),
              let proxy = connection.remoteObjectProxyWithErrorHandler({ _ in }) as? AppCommunication else {
            return false
        }
        proxy.recordObservationBatch?(observationBatch: data) { _ in }
        return true
    }

    /// App side: hand the current mode and rules to the extension. Silently
    /// reports an unavailable status when the extension is not running, which
    /// is the normal case for builds without one.
    public func sendSnapshot(
        _ snapshotJSON: Data,
        completionHandler: @escaping (SharedRuleBridge.SnapshotStatus) -> Void = { _ in }
    ) {
        var completed = false
        let completionLock = NSLock()
        let finish: (SharedRuleBridge.SnapshotStatus) -> Void = { status in
            completionLock.lock()
            guard !completed else {
                completionLock.unlock()
                return
            }
            completed = true
            completionLock.unlock()
            completionHandler(status)
        }

        do {
            try RuleTransportBoundary.validateSnapshotBytes(snapshotJSON)
        } catch {
            finish(.invalid(String(localized: "Network extension rejected the oversized or invalid rule snapshot: \(error.localizedDescription)")))
            return
        }
        guard let connection = connectionSnapshot() else {
            finish(Self.unavailableStatus(String(localized: "Network extension IPC is not connected.")))
            return
        }
        guard let proxy = connection.remoteObjectProxyWithErrorHandler({ error in
            finish(Self.unavailableStatus(String(localized: "Network extension IPC failed: \(error.localizedDescription).")))
        }) as? ProviderCommunication else {
            finish(Self.unavailableStatus(String(localized: "Network extension IPC proxy is unavailable.")))
            return
        }
        proxy.updateSnapshot(snapshotJSON: snapshotJSON) { statusJSON in
            finish(Self.decodeStatus(statusJSON))
        }
    }

    // MARK: - App side

    /// Called from the app once the extension is active. Connects to the
    /// extension's mach service and registers `delegate` to receive prompts.
    public func register(
        delegate: AppCommunication,
        completionHandler: @escaping (Bool, SharedRuleBridge.SnapshotStatus) -> Void
    ) {
        self.delegate = delegate

        var completed = false
        let completionLock = NSLock()
        let finish: (Bool, SharedRuleBridge.SnapshotStatus) -> Void = { ok, status in
            completionLock.lock()
            guard !completed else {
                completionLock.unlock()
                return
            }
            completed = true
            completionLock.unlock()
            completionHandler(ok, status)
        }

        // The extension runs as root, so its listener is registered in the
        // system domain. Without .privileged launchd searches the per-user GUI
        // domain instead and every lookup fails with "No such process", which
        // silently left the filter with no rules and no way to raise alerts.
        // HelperClient already talks to the root helper this way.
        let newConnection = NSXPCConnection(machServiceName: AppConstants.ipcMachServiceName,
                                            options: [.privileged])
        newConnection.exportedInterface = NSXPCInterface(with: AppCommunication.self)
        newConnection.exportedObject = delegate
        newConnection.remoteObjectInterface = NSXPCInterface(with: ProviderCommunication.self)
        newConnection.invalidationHandler = { [weak self, weak newConnection] in
            if self?.clearCurrentConnection(newConnection) == true { self?.onAppConnectionLost?() }
            finish(false, Self.unavailableStatus(String(localized: "Network extension rejected or invalidated the GUI XPC peer.")))
        }
        newConnection.interruptionHandler = { [weak self, weak newConnection] in
            // The extension process went away (its filter was restarted, or
            // macOS replaced it). Nothing reconnects this one by itself, so it
            // is closed; its invalidation no longer counts as a second loss.
            if self?.clearCurrentConnection(newConnection) == true { self?.onAppConnectionLost?() }
            newConnection?.invalidate()
        }
        // A connection from an earlier registration is closed, so the old
        // extension process is not left holding it. It is no longer current,
        // so its handlers do not report a lost link.
        let previous = replaceCurrentConnection(with: newConnection)
        previous?.invalidate()
        newConnection.resume()

        guard let proxy = newConnection.remoteObjectProxyWithErrorHandler({ error in
            finish(false, Self.unavailableStatus(String(localized: "Network extension IPC rejected the GUI peer or failed: \(error.localizedDescription).")))
        }) as? ProviderCommunication else {
            finish(false, Self.unavailableStatus(String(localized: "Network extension IPC proxy is unavailable.")))
            return
        }
        proxy.register { ok, statusJSON in
            finish(ok, Self.decodeStatus(statusJSON))
        }
    }
}

extension IPCConnection: NSXPCListenerDelegate {
    public func listener(_ listener: NSXPCListener, shouldAcceptNewConnection newConnection: NSXPCConnection) -> Bool {
        // This process's own listener check (`probeListenerLocked`): note
        // that the service reached us, and refuse the connection.
        if newConnection.processIdentifier == getpid() {
            probeLock.lock()
            selfProbeReached = true
            probeLock.unlock()
            return false
        }
        // The helper is checked against its own, narrower requirement; every
        // other peer must pass the GUI's.
        let fromHelper = XPCPeerValidator.isTrustedHelper(newConnection)
        if !fromHelper {
            guard XPCPeerValidator.isTrustedGUI(newConnection) else {
                PSLog.error(PSLog.netext,
                            "SECURITY: rejected XPC peer failing the FreeSnitch GUI code requirement (pid \(public: newConnection.processIdentifier)); no snapshot was accepted and filtering will fail open if no trusted GUI is connected.")
                return false
            }
        }
        // Extension side: the signed GUI connected. Export ProviderCommunication
        // and keep the connection so we can call promptUser on it later. Who
        // the peer is was decided here, once, from its verified identity, and
        // travels with every snapshot it sends.
        newConnection.exportedInterface = NSXPCInterface(with: ProviderCommunication.self)
        newConnection.exportedObject = ProviderEndpoint(owner: self, source: fromHelper ? .helper : .app)
        newConnection.remoteObjectInterface = NSXPCInterface(with: AppCommunication.self)
        newConnection.invalidationHandler = { [weak self, weak newConnection] in
            self?.clearCurrentConnection(newConnection)
        }
        newConnection.interruptionHandler = { [weak self, weak newConnection] in
            self?.clearCurrentConnection(newConnection)
        }
        // A CLI connection is allowed to inspect and update snapshots, but it
        // must not replace the GUI connection that answers interactive alerts.
        // The helper delivers policy only; it has no alert window either.
        if !fromHelper && !XPCPeerValidator.isCLI(newConnection) {
            setCurrentConnection(newConnection)
        }
        newConnection.resume()
        return true
    }

    private func connectionSnapshot() -> NSXPCConnection? {
        connectionLock.lock()
        defer { connectionLock.unlock() }
        return currentConnection
    }

    private func setCurrentConnection(_ connection: NSXPCConnection?) {
        connectionLock.lock()
        currentConnection = connection
        connectionLock.unlock()
    }

    /// App side: whether a connection made by `register` is still current.
    public var isAppConnected: Bool { connectionSnapshot() != nil }

    private func replaceCurrentConnection(with connection: NSXPCConnection) -> NSXPCConnection? {
        connectionLock.lock()
        defer { connectionLock.unlock() }
        let previous = currentConnection
        currentConnection = connection
        return previous === connection ? nil : previous
    }

    /// Whether `connection` was the current one and is now cleared.
    @discardableResult
    private func clearCurrentConnection(_ connection: NSXPCConnection?) -> Bool {
        guard let connection else { return false }
        connectionLock.lock()
        defer { connectionLock.unlock() }
        guard currentConnection === connection else { return false }
        currentConnection = nil
        return true
    }
}

extension IPCConnection: ProviderCommunication {
    public func register(_ completionHandler: @escaping (Bool, Data) -> Void) {
        completionHandler(true, statusAnswer())
    }

    public func readStatus(_ completionHandler: @escaping (Data) -> Void) {
        completionHandler(statusAnswer())
    }

    private func statusAnswer() -> Data {
        let receivers = liveReceivers()
        var status = Self.combinedStatus(receivers.map { $0.currentSnapshotStatus() })
            ?? .unavailable(String(localized: "Network extension has not received a rule snapshot from the GUI."))
        Self.describeExtension(&status, receivers: receivers)
        return Self.encodeStatus(status)
    }

    /// Adds what the extension knows about itself to a status answer, so a
    /// status query reports the running build, how many filters run, and
    /// whether any is fail-closed on its recovery list.
    static func describeExtension(_ status: inout SharedRuleBridge.SnapshotStatus,
                                  receivers: [PolicyReceiver],
                                  version: String? = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String) {
        status.extensionVersion = version
        status.filterInstances = receivers.count
        let states = receivers.compactMap { $0.currentFilterState() }
        guard !states.isEmpty else { return }
        status.failClosed = states.contains { $0.failClosed }
        status.onRecoveryList = states.contains { $0.onRecoveryList }
    }

    public func updateSnapshot(
        snapshotJSON: Data,
        completionHandler: @escaping (Data) -> Void
    ) {
        updateSnapshot(snapshotJSON: snapshotJSON, source: .app, completionHandler: completionHandler)
    }

    fileprivate func updateSnapshot(snapshotJSON: Data, source: SnapshotSource,
                                    completionHandler: @escaping (Data) -> Void) {
        let status = Self.combinedStatus(liveReceivers().map { $0.deliverSnapshot(snapshotJSON, from: source) })
            ?? .unavailable(String(localized: "Network extension is not ready to receive rule snapshots."))
        completionHandler(Self.encodeStatus(status))
    }
}

/// The object one accepted connection talks to. It carries the source
/// decided when the connection was accepted, so a snapshot's sender is never
/// re-derived from the peer's on-disk code later.
private final class ProviderEndpoint: NSObject, ProviderCommunication {
    private weak var owner: IPCConnection?
    private let source: IPCConnection.SnapshotSource

    init(owner: IPCConnection, source: IPCConnection.SnapshotSource) {
        self.owner = owner
        self.source = source
    }

    func register(_ completionHandler: @escaping (Bool, Data) -> Void) {
        guard let owner else { completionHandler(false, Data()); return }
        owner.checkIn(from: source)
        owner.register(completionHandler)
    }

    func updateSnapshot(snapshotJSON: Data, completionHandler: @escaping (Data) -> Void) {
        guard let owner else { completionHandler(Data()); return }
        owner.updateSnapshot(snapshotJSON: snapshotJSON, source: source, completionHandler: completionHandler)
    }

    /// Never a check-in: only `register` confirms the policy in force.
    func readStatus(_ completionHandler: @escaping (Data) -> Void) {
        guard let owner else { completionHandler(Data()); return }
        owner.readStatus(completionHandler)
    }
}
