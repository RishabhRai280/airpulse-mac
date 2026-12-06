import Foundation

enum DeviceCategory: String, Sendable {
    case laptop
    case desktop
    case tablet
    case phone
    case watch
    case console
    case tv
    case speaker
    case light
    case plug
    case camera
    case iot
    case router
    case generic

    var symbolName: String {
        switch self {
        case .laptop: return "laptopcomputer"
        case .desktop: return "desktopcomputer"
        case .tablet: return "ipad"
        case .phone: return "iphone"
        case .watch: return "applewatch"
        case .console: return "gamecontroller.fill"
        case .tv: return "tv.fill"
        case .speaker: return "hifispeaker.fill"
        case .light: return "lightbulb.fill"
        case .plug: return "powerplug.fill"
        case .camera: return "video.fill"
        case .iot: return "cpu.fill"
        case .router: return "wifi.router.fill"
        case .generic: return "wifi"
        }
    }

    var label: String {
        switch self {
        case .laptop: return "Laptop"
        case .desktop: return "Desktop"
        case .tablet: return "Tablet"
        case .phone: return "Phone"
        case .watch: return "Watch"
        case .console: return "Console"
        case .tv: return "Smart TV"
        case .speaker: return "Speaker"
        case .light: return "Smart Light"
        case .plug: return "Smart Plug"
        case .camera: return "Camera"
        case .iot: return "Smart Home / IoT"
        case .router: return "Router"
        case .generic: return "Device"
        }
    }
}

enum MacVendorLookup {
    static func isPrivateRandomizedMAC(_ mac: String) -> Bool {
        let clean = mac.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let parts = clean.split(separator: ":")
        guard let firstByte = parts.first, firstByte.count == 2,
              let secondChar = firstByte.last else {
            return false
        }
        // Locally administered bit (bit 1 of first octet) => 2nd hex char in {2, 6, a, e}
        return ["2", "6", "a", "e"].contains(secondChar)
    }

    static func vendor(for mac: String, hostname: String = "") -> String {
        let prefix = mac
            .lowercased()
            .replacingOccurrences(of: "-", with: ":")
            .split(separator: ":")
            .prefix(3)
            .joined(separator: ":")

        if let known = ouiTable[prefix] {
            return known
        }

        let lowerHost = hostname.lowercased()
        if lowerHost.contains("macbook") || lowerHost.contains("ipad") || lowerHost.contains("iphone") || lowerHost.contains("applewatch") {
            return isPrivateRandomizedMAC(mac) ? "Apple (Private MAC)" : "Apple"
        }
        if lowerHost.contains("s25") || lowerHost.contains("samsung") || lowerHost.contains("galaxy") {
            return isPrivateRandomizedMAC(mac) ? "Samsung (Private MAC)" : "Samsung"
        }
        if lowerHost.contains("nothing") {
            return isPrivateRandomizedMAC(mac) ? "Nothing (Private MAC)" : "Nothing"
        }
        if lowerHost.contains("moto") {
            return isPrivateRandomizedMAC(mac) ? "Motorola (Private MAC)" : "Motorola"
        }
        if lowerHost.contains("p110") || lowerHost.contains("p100") || lowerHost.contains("tapo") {
            return "TP-Link Tapo"
        }
        if lowerHost.contains("qubo") {
            return "Qubo Smart Home"
        }

        if isPrivateRandomizedMAC(mac) {
            return "Private / Randomized MAC"
        }
        return "Unknown Maker"
    }

    static func category(name: String, hostname: String, vendor: String) -> DeviceCategory {
        let combined = "\(name) \(hostname) \(vendor)".lowercased()
        let tokens = Set(
            combined.components(separatedBy: CharacterSet.alphanumerics.inverted)
                .filter { !$0.isEmpty }
        )

        func hasAny(_ words: [String]) -> Bool {
            words.contains { word in
                if word.contains(" ") || word.contains("-") {
                    return combined.contains(word)
                }
                return tokens.contains(word) || combined.contains(word) && word.count >= 5
            }
        }

        if hasAny(["macbook", "laptop", "thinkpad", "xps"]) {
            return .laptop
        }
        if hasAny(["imac", "mac mini", "mac studio", "desktop"]) {
            return .desktop
        }
        if hasAny(["ipad", "tablet", "galaxy tab", "mipad"]) {
            return .tablet
        }
        if hasAny(["iphone", "s25", "galaxy", "nothing", "pixel", "oneplus", "moto", "phone", "redmi", "realme", "poco", "vivo", "oppo"]) {
            return .phone
        }
        if hasAny(["applewatch", "watch"]) {
            return .watch
        }
        if hasAny(["webos", "bravia", "firetv", "gaoshengda", "chromecast", "appletv", "smarttv"]) || tokens.contains("tv") {
            return .tv
        }
        if hasAny(["playstation", "ps5", "ps4", "sony interactive", "xbox", "nintendo", "steamdeck"]) {
            return .console
        }
        if hasAny(["google-home", "homepod", "echo", "alexa", "nest-mini", "sonos"]) {
            return .speaker
        }
        if hasAny(["bulb", "lamp"]) || tokens.contains("light") {
            return .light
        }
        if hasAny(["p110", "p100", "tapo", "smartplug"]) || tokens.contains("plug") || tokens.contains("switch") {
            return .plug
        }
        if hasAny(["ipcam", "webcam", "camera", "cctv", "doorbell", "sigmastar", "ezviz", "hikvision"]) || tokens.contains("cam") {
            return .camera
        }
        if hasAny(["espressif", "raspberry", "tuya", "shelly", "qubo", "amazon"]) || tokens.contains("esp") || tokens.contains("iot") {
            return .iot
        }
        if hasAny(["nokia", "alcatel", "router"]) {
            return .router
        }
        return .generic
    }

    private static let ouiTable: [String: String] = [
        "78:17:35": "Nokia / Alcatel-Lucent",
        "44:07:0b": "Google",
        "74:40:be": "LG Electronics",
        "98:fa:2e": "Sony Interactive (PlayStation)",
        "c0:8d:51": "Amazon Technologies",
        "3c:e4:41": "Amazon Technologies",
        "08:3a:8d": "Espressif (Smart Home / IoT)",
        "2c:f4:32": "Espressif (Smart Home / IoT)",
        "18:fe:34": "Espressif (Smart Home / IoT)",
        "a4:cf:12": "Espressif (Smart Home / IoT)",
        "24:6f:28": "Espressif (Smart Home / IoT)",
        "64:57:25": "Gaoshengda (Smart TV Wi-Fi)",
        "50:7b:91": "Sigmastar (Camera / TV Box)",
        "dc:a6:32": "Raspberry Pi",
        "b8:27:eb": "Raspberry Pi",
        "e4:5f:01": "Raspberry Pi",
        "f0:18:98": "Apple",
        "3c:22:fb": "Apple",
        "a4:83:e7": "Apple",
        "00:1a:11": "Google",
        "f4:f5:d8": "Google",
        "54:60:09": "Google",
        "ec:fa:bc": "Espressif",
        "cc:50:e3": "Espressif",
        "84:cc:a8": "Espressif",
        "ac:a7:f1": "TP-Link Tapo",
        "b0:be:76": "TP-Link",
        "50:c7:bf": "TP-Link",
        "d8:07:b6": "TP-Link"
    ]
}
