import Foundation
import CoreWLAN

struct MacWiFiStatus: Sendable, Equatable {
    let interfaceName: String
    let ssid: String?
    let bssid: String?
    let band: String
    let channel: Int
    let channelWidthMHz: Int
    let rssi: Int
    let noise: Int
    let transmitRateMbps: Double
    let phyMode: String
    let security: String
    let isConnected: Bool
    let isPowerOn: Bool

    init(
        interfaceName: String,
        ssid: String?,
        bssid: String?,
        band: String,
        channel: Int,
        channelWidthMHz: Int,
        rssi: Int,
        noise: Int,
        transmitRateMbps: Double,
        phyMode: String,
        security: String,
        isConnected: Bool,
        isPowerOn: Bool = true
    ) {
        self.interfaceName = interfaceName
        self.ssid = ssid
        self.bssid = bssid
        self.band = band
        self.channel = channel
        self.channelWidthMHz = channelWidthMHz
        self.rssi = rssi
        self.noise = noise
        self.transmitRateMbps = transmitRateMbps
        self.phyMode = phyMode
        self.security = security
        self.isConnected = isConnected
        self.isPowerOn = isPowerOn
    }

    var signalQualityLabel: String {
        if !isPowerOn { return "Wi-Fi Off" }
        if !isConnected { return "Disconnected" }
        switch rssi {
        case -55...0: return "Excellent"
        case -65 ..< -55: return "Good"
        case -75 ..< -65: return "Fair"
        default: return "Weak"
        }
    }
}

struct NeighborNetwork: Identifiable, Sendable {
    let id: String
    let ssid: String
    let bssid: String
    let band: String
    let channel: Int
    let widthMHz: Int
    let rssi: Int
    let isHidden: Bool
}

enum WiFiInspector {
    static func currentStatus() -> MacWiFiStatus {
        guard let iface = CWWiFiClient.shared().interface() else {
            return MacWiFiStatus(
                interfaceName: "en0",
                ssid: nil,
                bssid: nil,
                band: "Off",
                channel: 0,
                channelWidthMHz: 0,
                rssi: 0,
                noise: 0,
                transmitRateMbps: 0,
                phyMode: "None",
                security: "None",
                isConnected: false,
                isPowerOn: false
            )
        }

        let powerOn = iface.powerOn()
        let ch = powerOn ? iface.wlanChannel() : nil
        let rssi = powerOn ? iface.rssiValue() : 0
        let connected = (powerOn && ch != nil && rssi != 0)
        let ifaceName = iface.interfaceName ?? "en0"

        guard connected else {
            return MacWiFiStatus(
                interfaceName: ifaceName,
                ssid: nil,
                bssid: nil,
                band: powerOn ? "Not Connected" : "Off",
                channel: 0,
                channelWidthMHz: 0,
                rssi: 0,
                noise: 0,
                transmitRateMbps: 0,
                phyMode: "None",
                security: "None",
                isConnected: false,
                isPowerOn: powerOn
            )
        }

        let band = bandLabel(ch?.channelBand)
        let width = widthMHz(ch?.channelWidth)

        return MacWiFiStatus(
            interfaceName: ifaceName,
            ssid: iface.ssid(),
            bssid: iface.bssid(),
            band: band,
            channel: ch?.channelNumber ?? 0,
            channelWidthMHz: width,
            rssi: rssi,
            noise: iface.noiseMeasurement(),
            transmitRateMbps: iface.transmitRate(),
            phyMode: phyLabel(iface.activePHYMode()),
            security: securityLabel(iface.security()),
            isConnected: true,
            isPowerOn: powerOn
        )
    }

    static func scanNeighbors() -> [NeighborNetwork] {
        guard let iface = CWWiFiClient.shared().interface(), iface.powerOn() else { return [] }

        var networks: Set<CWNetwork> = []
        if let scanned = try? iface.scanForNetworks(withName: nil), !scanned.isEmpty {
            networks = scanned
        } else if let cached = iface.cachedScanResults(), !cached.isEmpty {
            networks = cached
        }

        let mapped: [NeighborNetwork] = networks.map { net in
            let ch = net.wlanChannel
            let ssidName = net.ssid?.trimmingCharacters(in: .whitespacesAndNewlines)
            let isHidden = (ssidName == nil || ssidName?.isEmpty == true)
            let bssid = net.bssid ?? UUID().uuidString
            let chNum = ch?.channelNumber ?? 0
            return NeighborNetwork(
                id: "\(bssid)-\(chNum)-\(ssidName ?? "hidden")",
                ssid: isHidden ? "<Hidden / Redacted by macOS>" : ssidName!,
                bssid: bssid,
                band: bandLabel(ch?.channelBand),
                channel: chNum,
                widthMHz: widthMHz(ch?.channelWidth),
                rssi: net.rssiValue,
                isHidden: isHidden
            )
        }

        return mapped.sorted { $0.rssi > $1.rssi }
    }

    private static func bandLabel(_ band: CWChannelBand?) -> String {
        switch band {
        case .band2GHz: return "2.4 GHz"
        case .band5GHz: return "5 GHz"
        case .band6GHz: return "6 GHz"
        default: return "Unknown"
        }
    }

    private static func widthMHz(_ width: CWChannelWidth?) -> Int {
        switch width {
        case .width20MHz: return 20
        case .width40MHz: return 40
        case .width80MHz: return 80
        case .width160MHz: return 160
        default: return 0
        }
    }

    private static func phyLabel(_ mode: CWPHYMode) -> String {
        switch mode {
        case .mode11a: return "802.11a"
        case .mode11b: return "802.11b"
        case .mode11g: return "802.11g"
        case .mode11n: return "802.11n (Wi-Fi 4)"
        case .mode11ac: return "802.11ac (Wi-Fi 5)"
        case .mode11ax: return "802.11ax (Wi-Fi 6)"
        default: return "Unknown"
        }
    }

    private static func securityLabel(_ sec: CWSecurity) -> String {
        switch sec {
        case .none: return "Open"
        case .WEP: return "WEP"
        case .wpaPersonal, .wpaPersonalMixed: return "WPA Personal"
        case .wpa2Personal: return "WPA2 Personal"
        case .personal: return "WPA2/WPA3 Personal"
        case .wpa3Personal, .wpa3Transition: return "WPA3 Personal"
        case .wpaEnterprise, .wpa2Enterprise, .wpa3Enterprise, .enterprise: return "Enterprise"
        default: return "Secured"
        }
    }
}
