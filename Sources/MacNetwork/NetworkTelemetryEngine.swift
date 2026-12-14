import Darwin
import Foundation

struct ThroughputSample: Identifiable, Sendable {
    let id: UUID
    let timestamp: Date
    let rxBytesPerSec: Double
    let txBytesPerSec: Double

    init(id: UUID = UUID(), timestamp: Date = Date(), rxBytesPerSec: Double, txBytesPerSec: Double) {
        self.id = id
        self.timestamp = timestamp
        self.rxBytesPerSec = rxBytesPerSec
        self.txBytesPerSec = txBytesPerSec
    }
}

struct HeartbeatSample: Identifiable, Sendable {
    let id: UUID
    let timestamp: Date
    let gatewayMs: Double?
    let internetMs: Double?

    init(id: UUID = UUID(), timestamp: Date = Date(), gatewayMs: Double?, internetMs: Double?) {
        self.id = id
        self.timestamp = timestamp
        self.gatewayMs = gatewayMs
        self.internetMs = internetMs
    }
}

struct InterfaceByteSnapshot: Sendable {
    let interfaceName: String
    let rxBytes: UInt64
    let txBytes: UInt64
    let capturedAt: Date
}

enum NetworkTelemetryReader {
    static func readInterfaceBytes(preferredInterface: String = "en0", strictMatch: Bool = false) -> InterfaceByteSnapshot? {
        var ifaddrPtr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddrPtr) == 0, let first = ifaddrPtr else { return nil }
        defer { freeifaddrs(ifaddrPtr) }

        var fallback: InterfaceByteSnapshot?
        var cur: UnsafeMutablePointer<ifaddrs>? = first

        while let ptr = cur {
            let flags = Int32(ptr.pointee.ifa_flags)
            let isUp = (flags & IFF_UP) != 0 && (flags & IFF_LOOPBACK) == 0 && (flags & IFF_RUNNING) != 0
            if isUp,
               let sa = ptr.pointee.ifa_addr,
               sa.pointee.sa_family == UInt8(AF_LINK),
               let rawData = ptr.pointee.ifa_data {
                let name = String(cString: ptr.pointee.ifa_name)
                let data = rawData.assumingMemoryBound(to: if_data.self).pointee
                let snap = InterfaceByteSnapshot(
                    interfaceName: name,
                    rxBytes: UInt64(data.ifi_ibytes),
                    txBytes: UInt64(data.ifi_obytes),
                    capturedAt: Date()
                )
                if name == preferredInterface {
                    return snap
                }
                if !strictMatch && fallback == nil && name.hasPrefix("en") {
                    fallback = snap
                }
            }
            cur = ptr.pointee.ifa_next
        }
        return strictMatch ? nil : fallback
    }

    static func computeRate(previous: InterfaceByteSnapshot, current: InterfaceByteSnapshot) -> ThroughputSample? {
        guard previous.interfaceName == current.interfaceName else { return nil }
        let dt = current.capturedAt.timeIntervalSince(previous.capturedAt)
        guard dt > 0.25 else { return nil }
        guard current.rxBytes >= previous.rxBytes, current.txBytes >= previous.txBytes else { return nil }

        let rxRate = Double(current.rxBytes - previous.rxBytes) / dt
        let txRate = Double(current.txBytes - previous.txBytes) / dt
        return ThroughputSample(timestamp: current.capturedAt, rxBytesPerSec: rxRate, txBytesPerSec: txRate)
    }

    static func formatBytesPerSec(_ bytesPerSec: Double) -> String {
        if bytesPerSec >= 1_048_576 {
            return String(format: "%.1f MB/s", bytesPerSec / 1_048_576.0)
        }
        if bytesPerSec >= 1_024 {
            return String(format: "%.0f KB/s", bytesPerSec / 1_024.0)
        }
        return String(format: "%.0f B/s", max(0, bytesPerSec))
    }

    static func formatCompactMenuRate(_ bytesPerSec: Double) -> String {
        if bytesPerSec >= 1_048_576 {
            return String(format: "%.1fM", bytesPerSec / 1_048_576.0)
        }
        if bytesPerSec >= 10_240 {
            return String(format: "%.0fK", bytesPerSec / 1_024.0)
        }
        return "0K"
    }
}
