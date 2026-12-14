import CoreWLAN
import Foundation
import Network

struct NetworkTopologySnapshot: Sendable, Equatable {
    let isSatisfied: Bool
    let usesWiFi: Bool
    let usesWired: Bool
    let availableInterfaces: [String]
}

final class NetworkChangeMonitor: NSObject, CWEventDelegate, @unchecked Sendable {
    private let pathMonitor = NWPathMonitor()
    private let queue = DispatchQueue(label: "local.homewifi.networkmonitor")
    private let lock = NSLock()
    private var debounceWorkItem: DispatchWorkItem?
    private var lastSnapshot = NetworkTopologySnapshot(
        isSatisfied: true,
        usesWiFi: false,
        usesWired: false,
        availableInterfaces: []
    )
    private var isStarted = false
    private let onChange: @Sendable (NetworkTopologySnapshot) -> Void

    init(onChange: @escaping @Sendable (NetworkTopologySnapshot) -> Void) {
        self.onChange = onChange
        super.init()
    }

    deinit {
        stop()
    }

    func start() {
        lock.lock()
        guard !isStarted else {
            lock.unlock()
            return
        }
        isStarted = true
        lock.unlock()

        pathMonitor.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            let snap = NetworkTopologySnapshot(
                isSatisfied: path.status == .satisfied,
                usesWiFi: path.usesInterfaceType(.wifi),
                usesWired: path.usesInterfaceType(.wiredEthernet),
                availableInterfaces: path.availableInterfaces.map(\.name).sorted()
            )
            self.lock.lock()
            self.lastSnapshot = snap
            self.lock.unlock()
            self.scheduleNotify()
        }
        pathMonitor.start(queue: queue)

        let wifi = CWWiFiClient.shared()
        wifi.delegate = self
        try? wifi.startMonitoringEvent(with: .powerDidChange)
        try? wifi.startMonitoringEvent(with: .linkDidChange)
        try? wifi.startMonitoringEvent(with: .ssidDidChange)
        try? wifi.startMonitoringEvent(with: .bssidDidChange)
    }

    func stop() {
        lock.lock()
        guard isStarted else {
            lock.unlock()
            return
        }
        isStarted = false
        debounceWorkItem?.cancel()
        debounceWorkItem = nil
        lock.unlock()

        pathMonitor.cancel()
        let wifi = CWWiFiClient.shared()
        try? wifi.stopMonitoringAllEvents()
        if wifi.delegate === self {
            wifi.delegate = nil
        }
    }

    func currentSnapshot() -> NetworkTopologySnapshot {
        lock.lock()
        defer { lock.unlock() }
        return lastSnapshot
    }

    private func scheduleNotify() {
        lock.lock()
        guard isStarted else {
            lock.unlock()
            return
        }
        debounceWorkItem?.cancel()
        let snap = lastSnapshot
        let work = DispatchWorkItem { [weak self] in
            self?.onChange(snap)
        }
        debounceWorkItem = work
        lock.unlock()

        queue.asyncAfter(deadline: .now() + 0.35, execute: work)
    }

    // MARK: - CWEventDelegate

    func powerStateDidChangeForWiFiInterface(withName interfaceName: String) {
        scheduleNotify()
    }

    func linkDidChangeForWiFiInterface(withName interfaceName: String) {
        scheduleNotify()
    }

    func ssidDidChangeForWiFiInterface(withName interfaceName: String) {
        scheduleNotify()
    }

    func bssidDidChangeForWiFiInterface(withName interfaceName: String) {
        scheduleNotify()
    }
}
