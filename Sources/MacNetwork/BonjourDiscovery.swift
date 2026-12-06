import Foundation
import Network

struct BonjourServiceHit: Sendable {
    let ipAddress: String
    let friendlyName: String
    let serviceLabel: String
}

private final class BonjourAccumulator: @unchecked Sendable {
    private let lock = NSLock()
    private var browsers: [NWBrowser] = []
    private var connections: [NWConnection] = []
    private var hitsByIP: [String: BonjourServiceHit] = [:]
    private var seenEndpoints = Set<String>()
    private var finished = false

    func addBrowser(_ browser: NWBrowser) {
        lock.lock()
        if !finished {
            browsers.append(browser)
        }
        lock.unlock()
    }

    func markEndpointIfActive(_ key: String) -> Bool {
        lock.lock()
        let ok = !finished && seenEndpoints.insert(key).inserted
        lock.unlock()
        return ok
    }

    func trackConnection(_ conn: NWConnection) -> Bool {
        lock.lock()
        let ok = !finished
        if ok {
            connections.append(conn)
        }
        lock.unlock()
        return ok
    }

    func recordHit(ip: String, friendlyName: String, serviceLabel: String) {
        lock.lock()
        if hitsByIP[ip] == nil {
            hitsByIP[ip] = BonjourServiceHit(
                ipAddress: ip,
                friendlyName: friendlyName,
                serviceLabel: serviceLabel
            )
        }
        lock.unlock()
    }

    func finalize() -> [String: BonjourServiceHit]? {
        lock.lock()
        guard !finished else {
            lock.unlock()
            return nil
        }
        finished = true
        let result = hitsByIP
        let activeBrowsers = browsers
        let activeConns = connections
        browsers.removeAll()
        connections.removeAll()
        lock.unlock()

        activeBrowsers.forEach { $0.cancel() }
        activeConns.forEach { $0.cancel() }
        return result
    }
}

enum BonjourDiscovery {
    private static let serviceTypes: [(type: String, label: String)] = [
        ("_airplay._tcp", "AirPlay"),
        ("_googlecast._tcp", "Cast / Smart Home"),
        ("_hap._tcp", "HomeKit"),
        ("_ipp._tcp", "Printer"),
        ("_smb._tcp", "File Share"),
        ("_companion-link._tcp", "Apple Device"),
        ("_spotify-connect._tcp", "Speaker")
    ]

    static func discover(timeoutSeconds: Double = 1.0) async -> [String: BonjourServiceHit] {
        await withCheckedContinuation { continuation in
            let queue = DispatchQueue(label: "local.homewifi.bonjour", attributes: .concurrent)
            let state = BonjourAccumulator()

            for entry in serviceTypes {
                let params = NWParameters.tcp
                params.includePeerToPeer = false
                let browser = NWBrowser(for: .bonjour(type: entry.type, domain: "local."), using: params)
                browser.browseResultsChangedHandler = { results, _ in
                    for result in results {
                        guard case let .service(name, type, domain, _) = result.endpoint else { continue }
                        let key = "\(name)|\(type)|\(domain)"
                        guard state.markEndpointIfActive(key) else { continue }

                        let conn = NWConnection(to: result.endpoint, using: NWParameters.tcp)
                        guard state.trackConnection(conn) else {
                            conn.cancel()
                            continue
                        }

                        conn.stateUpdateHandler = { connState in
                            switch connState {
                            case .ready:
                                if case let .hostPort(host, _) = conn.currentPath?.remoteEndpoint,
                                   case let .ipv4(ipv4) = host {
                                    let raw = ipv4.rawValue
                                    if raw.count == 4 {
                                        let ip = "\(raw[0]).\(raw[1]).\(raw[2]).\(raw[3])"
                                        let cleanName = name.trimmingCharacters(in: .whitespacesAndNewlines)
                                        if !cleanName.isEmpty {
                                            state.recordHit(ip: ip, friendlyName: cleanName, serviceLabel: entry.label)
                                        }
                                    }
                                }
                                conn.cancel()
                            case .failed, .cancelled:
                                conn.cancel()
                            default:
                                break
                            }
                        }
                        conn.start(queue: queue)
                    }
                }
                state.addBrowser(browser)
                browser.start(queue: queue)
            }

            queue.asyncAfter(deadline: .now() + timeoutSeconds) {
                if let hits = state.finalize() {
                    continuation.resume(returning: hits)
                }
            }
        }
    }
}
