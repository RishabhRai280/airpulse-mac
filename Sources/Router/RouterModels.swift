import Foundation

struct RouterDeviceInfo: Sendable {
    let modelName: String
    let softwareVersion: String
    let hardwareVersion: String
    let serialNumber: String
    let uptimeSeconds: Int
    let memoryUsagePercent: Int
    let cpuTempCelsius: String
    let gponLinkStatus: String
    let rxPowerDbm: String
    let txPowerDbm: String

    var uptimeFormatted: String {
        let days = uptimeSeconds / 86_400
        let hours = (uptimeSeconds % 86_400) / 3_600
        let mins = (uptimeSeconds % 3_600) / 60
        if days > 0 { return "\(days)d \(hours)h \(mins)m" }
        if hours > 0 { return "\(hours)h \(mins)m" }
        return "\(mins)m"
    }

    static let fallback = RouterDeviceInfo(
        modelName: "Nokia GPON Router",
        softwareVersion: "—",
        hardwareVersion: "—",
        serialNumber: "—",
        uptimeSeconds: 0,
        memoryUsagePercent: 0,
        cpuTempCelsius: "—",
        gponLinkStatus: "Status unavailable",
        rxPowerDbm: "—",
        txPowerDbm: "—"
    )
}

struct WANStatusInfo: Sendable {
    let connectionStatus: String
    let serviceName: String
    let externalIPv4: String
    let dnsServers: String
    let uptimeSeconds: Int

    var isConnected: Bool {
        connectionStatus.lowercased().contains("connected")
    }

    static let fallback = WANStatusInfo(
        connectionStatus: "Unavailable",
        serviceName: "WAN Status Timed Out",
        externalIPv4: "—",
        dnsServers: "—",
        uptimeSeconds: 0
    )
}

enum SafeSecurityProfile: String, CaseIterable, Identifiable, Codable, Sendable {
    case wpa2AES = "WPA2-PSK (AES) — Recommended"
    case wpaMixed = "WPA/WPA2 Mixed (Compatibility)"

    var id: String { rawValue }
}

struct WiFiBandSettings: Sendable, Equatable {
    let band: WiFiBand
    let wlID: Int
    let enabled: Bool
    let ssid: String
    let ssidBroadcast: Bool
    let standard: String
    let autoChannel: Bool
    let channel: String // "Auto" or numeric string e.g. "44"
    let currentChannelInUse: String
    let bandwidthCode: String // "0" = 20MHz, "1" = 40MHz, "2" = 80MHz (5G) or 20/40 (2.4G)
    let bandwidthDisplay: String
    let transmitPower: String // "100", "75", "50", "25"
    let wmmEnabled: Bool
    let isolationEnabled: Bool
    let wpsEnabled: Bool
    let maxUsers: Int
    let totalMaxUsers: Int
    let beaconType: String
    let wpaEncryptionModes: String

    var securityProfile: SafeSecurityProfile {
        if beaconType == "11i" && wpaEncryptionModes == "AESEncryption" {
            return .wpa2AES
        }
        return .wpaMixed
    }

    var securitySummary: String {
        if beaconType == "11i" && wpaEncryptionModes == "AESEncryption" {
            return "WPA2-Personal (AES)"
        } else if beaconType.contains("WPA") {
            return "\(beaconType) (\(wpaEncryptionModes))"
        } else if beaconType == "None" || beaconType == "Basic" {
            return "Open / Legacy (Upgrade recommended)"
        }
        return "\(beaconType) \(wpaEncryptionModes)"
    }

    func toSnapshot(reason: String) -> WiFiConfigSnapshot {
        WiFiConfigSnapshot(
            id: UUID(),
            timestamp: Date(),
            reason: reason,
            band: band,
            enabled: enabled,
            standard: standard,
            channel: autoChannel ? "Auto" : channel,
            bandwidthCode: bandwidthCode,
            transmitPower: transmitPower,
            wmmEnabled: wmmEnabled,
            ssid: ssid,
            ssidBroadcast: ssidBroadcast,
            encryptionMode: beaconType,
            wpaVersion: beaconType,
            wpaCipher: wpaEncryptionModes,
            isolationEnabled: isolationEnabled
        )
    }
}

struct WiFiBandDraft: Sendable, Equatable {
    let band: WiFiBand
    var enabled: Bool
    var channel: String
    var bandwidthCode: String
    var transmitPower: String
    var wmmEnabled: Bool
    var isolationEnabled: Bool
    var securityProfile: SafeSecurityProfile

    init(from settings: WiFiBandSettings) {
        self.band = settings.band
        self.enabled = settings.enabled
        self.channel = settings.autoChannel ? "Auto" : settings.channel
        self.bandwidthCode = settings.bandwidthCode
        self.transmitPower = ["100", "75", "50", "25"].contains(settings.transmitPower) ? settings.transmitPower : "100"
        self.wmmEnabled = settings.wmmEnabled
        self.isolationEnabled = settings.isolationEnabled
        self.securityProfile = settings.securityProfile
    }

    init(from snapshot: WiFiConfigSnapshot) {
        self.band = snapshot.band
        self.enabled = snapshot.enabled
        self.channel = snapshot.channel
        self.bandwidthCode = snapshot.bandwidthCode
        self.transmitPower = ["100", "75", "50", "25"].contains(snapshot.transmitPower) ? snapshot.transmitPower : "100"
        self.wmmEnabled = snapshot.wmmEnabled
        self.isolationEnabled = snapshot.isolationEnabled ?? false
        self.securityProfile = (snapshot.wpaVersion == "11i" && snapshot.wpaCipher == "AESEncryption")
            ? .wpa2AES
            : .wpaMixed
    }
}

struct MergedNetworkDevice: Identifiable, Sendable {
    let id: String
    let mac: String
    let ipAddress: String
    let hostname: String
    let vendor: String
    let nickname: String
    let notes: String
    let isTrusted: Bool
    let isPrivateMAC: Bool
    let isActive: Bool
    let band: String
    let ssid: String
    let signalDbm: Int?
    let downlinkMbps: Double?
    let uplinkMbps: Double?
    let operatingStandard: String?
    let connectedSeconds: Int?
    let leaseRemainingSeconds: Int?

    var displayName: String {
        if !nickname.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return nickname
        }
        if !hostname.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && hostname != "*"
            && !hostname.lowercased().hasPrefix("unknown") {
            return hostname
        }
        if vendor != "Unknown Maker" && vendor != "Private / Randomized MAC" {
            return vendor
        }
        return "Unlabeled Device (\(mac.suffix(5)))"
    }

    var isUnrecognized: Bool {
        !isTrusted
    }

    var isUnlabeledUnknown: Bool {
        nickname.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && (hostname.isEmpty || hostname == "*" || hostname.lowercased().hasPrefix("unknown"))
            && (vendor == "Unknown Maker" || vendor == "Private / Randomized MAC")
    }

    var signalBars: Int {
        guard let rssi = signalDbm, rssi < 0 else { return 0 }
        switch rssi {
        case -55...0: return 4
        case -65 ..< -55: return 3
        case -75 ..< -65: return 2
        default: return 1
        }
    }

    var signalLabel: String {
        guard let rssi = signalDbm, rssi < 0 else { return isActive ? "Active (LAN)" : "Idle" }
        switch rssi {
        case -55...0: return "\(rssi) dBm (Excellent)"
        case -65 ..< -55: return "\(rssi) dBm (Good)"
        case -75 ..< -65: return "\(rssi) dBm (Fair)"
        default: return "\(rssi) dBm (Weak)"
        }
    }
}

struct DashboardBundle: Sendable {
    let deviceInfo: RouterDeviceInfo
    let wanStatus: WANStatusInfo
    let band24: WiFiBandSettings?
    let band5: WiFiBandSettings?
    let devices: [MergedNetworkDevice]
    let endpointHealth: [EndpointDiagnostic]
    let warnings: [String]
    let fetchedAt: Date
}
