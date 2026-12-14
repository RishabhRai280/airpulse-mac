import Foundation

struct DeviceNicknameRecord: Codable, Sendable, Equatable {
    let mac: String
    var nickname: String
    var notes: String
    var isTrusted: Bool
    var firstSeen: Date
    var lastSeen: Date

    enum CodingKeys: String, CodingKey {
        case mac, nickname, notes, isTrusted, firstSeen, lastSeen
    }

    init(
        mac: String,
        nickname: String,
        notes: String,
        isTrusted: Bool = true,
        firstSeen: Date,
        lastSeen: Date
    ) {
        self.mac = mac
        self.nickname = nickname
        self.notes = notes
        self.isTrusted = isTrusted
        self.firstSeen = firstSeen
        self.lastSeen = lastSeen
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        mac = try container.decode(String.self, forKey: .mac)
        nickname = try container.decodeIfPresent(String.self, forKey: .nickname) ?? ""
        notes = try container.decodeIfPresent(String.self, forKey: .notes) ?? ""
        firstSeen = try container.decodeIfPresent(Date.self, forKey: .firstSeen) ?? Date()
        lastSeen = try container.decodeIfPresent(Date.self, forKey: .lastSeen) ?? firstSeen
        isTrusted = try container.decodeIfPresent(Bool.self, forKey: .isTrusted)
            ?? !nickname.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }
}

struct SpeedTestRecord: Codable, Identifiable, Sendable {
    let id: UUID
    let timestamp: Date
    let interfaceName: String
    let bandLabel: String
    let downloadMbps: Double
    let uploadMbps: Double
    let idleLatencyMs: Double
    let responsivenessRPM: Double
    let loadedLatencyMs: Double
    let endpoint: String
}

/// Non-secret snapshot of router Wi-Fi settings saved before any change for 1-click Undo.
struct WiFiConfigSnapshot: Codable, Identifiable, Sendable, Equatable {
    let id: UUID
    let timestamp: Date
    let reason: String
    let band: WiFiBand
    let enabled: Bool
    let standard: String
    let channel: String // "Auto" or numeric string
    let bandwidthCode: String // "0" = 20MHz, "1" = 40MHz, "2" = 80MHz or 20/40MHz
    let transmitPower: String // "100", "75", "50", "25"
    let wmmEnabled: Bool
    let ssid: String
    let ssidBroadcast: Bool
    let encryptionMode: String // Raw router encryption identifier (never passphrase)
    let wpaVersion: String
    let wpaCipher: String
    let isolationEnabled: Bool?

    init(
        id: UUID,
        timestamp: Date,
        reason: String,
        band: WiFiBand,
        enabled: Bool,
        standard: String,
        channel: String,
        bandwidthCode: String,
        transmitPower: String,
        wmmEnabled: Bool,
        ssid: String,
        ssidBroadcast: Bool,
        encryptionMode: String,
        wpaVersion: String,
        wpaCipher: String,
        isolationEnabled: Bool? = nil
    ) {
        self.id = id
        self.timestamp = timestamp
        self.reason = reason
        self.band = band
        self.enabled = enabled
        self.standard = standard
        self.channel = channel
        self.bandwidthCode = bandwidthCode
        self.transmitPower = transmitPower
        self.wmmEnabled = wmmEnabled
        self.ssid = ssid
        self.ssidBroadcast = ssidBroadcast
        self.encryptionMode = encryptionMode
        self.wpaVersion = wpaVersion
        self.wpaCipher = wpaCipher
        self.isolationEnabled = isolationEnabled
    }

    var bandwidthDisplay: String {
        switch bandwidthCode {
        case "0": return "20 MHz"
        case "1": return "40 MHz"
        case "2": return band == .band5GHz ? "80 MHz" : "20/40 MHz"
        default: return bandwidthCode
        }
    }
}

struct AuditEntry: Codable, Identifiable, Sendable {
    let id: UUID
    let timestamp: Date
    let action: String
    let details: String
    let succeeded: Bool
}

enum WiFiBand: String, Codable, CaseIterable, Identifiable, Sendable {
    case band24GHz = "2.4 GHz"
    case band5GHz = "5 GHz"

    var id: String { rawValue }
}

final class LocalDatabase: @unchecked Sendable {
    static let shared = LocalDatabase()

    private let fileManager = FileManager.default
    private let encoder: JSONEncoder
    private let decoder: JSONDecoder
    private let queue = DispatchQueue(label: "local.homewifi.database")

    private init() {
        encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601

        decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
    }

    var appSupportDir: URL {
        if let override = ProcessInfo.processInfo.environment["HOMEWIFI_DATA_DIR"], !override.isEmpty {
            let dir = URL(fileURLWithPath: override, isDirectory: true)
            ensureDirectory(dir)
            return dir
        }
        let base = fileManager.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("Library/Application Support")
        let dir = base.appendingPathComponent("HomeWiFi", isDirectory: true)
        ensureDirectory(dir)
        return dir
    }

    private var snapshotsDir: URL {
        let dir = appSupportDir.appendingPathComponent("snapshots", isDirectory: true)
        ensureDirectory(dir)
        return dir
    }

    private var devicesURL: URL { appSupportDir.appendingPathComponent("devices.json") }
    private var speedsURL: URL { appSupportDir.appendingPathComponent("speed_history.json") }
    private var auditURL: URL { appSupportDir.appendingPathComponent("audit_log.json") }

    private func ensureDirectory(_ url: URL) {
        if !fileManager.fileExists(atPath: url.path) {
            try? fileManager.createDirectory(at: url, withIntermediateDirectories: true)
        }
    }

    // MARK: - Device Nicknames & Trust

    func loadNicknames() -> [String: DeviceNicknameRecord] {
        queue.sync {
            guard let data = try? Data(contentsOf: devicesURL),
                  let list = try? decoder.decode([DeviceNicknameRecord].self, from: data) else {
                return [:]
            }
            return Dictionary(uniqueKeysWithValues: list.map { ($0.mac.lowercased(), $0) })
        }
    }

    func saveNickname(mac: String, nickname: String, notes: String = "", isTrusted: Bool = true) {
        let normalized = mac.lowercased()
        queue.sync {
            var map = (try? Data(contentsOf: devicesURL))
                .flatMap { try? decoder.decode([DeviceNicknameRecord].self, from: $0) }
                .map { Dictionary(uniqueKeysWithValues: $0.map { ($0.mac.lowercased(), $0) }) } ?? [:]

            let now = Date()
            if var existing = map[normalized] {
                existing.nickname = nickname
                existing.notes = notes
                existing.isTrusted = isTrusted
                existing.lastSeen = now
                map[normalized] = existing
            } else {
                map[normalized] = DeviceNicknameRecord(
                    mac: normalized,
                    nickname: nickname,
                    notes: notes,
                    isTrusted: isTrusted,
                    firstSeen: now,
                    lastSeen: now
                )
            }

            if let data = try? encoder.encode(Array(map.values).sorted { $0.mac < $1.mac }) {
                try? data.write(to: devicesURL, options: .atomic)
            }
        }
    }

    func trustDevices(macs: [String]) {
        queue.sync {
            var map = (try? Data(contentsOf: devicesURL))
                .flatMap { try? decoder.decode([DeviceNicknameRecord].self, from: $0) }
                .map { Dictionary(uniqueKeysWithValues: $0.map { ($0.mac.lowercased(), $0) }) } ?? [:]

            let now = Date()
            for rawMac in macs {
                let normalized = rawMac.lowercased()
                if var existing = map[normalized] {
                    existing.isTrusted = true
                    existing.lastSeen = now
                    map[normalized] = existing
                } else {
                    map[normalized] = DeviceNicknameRecord(
                        mac: normalized,
                        nickname: "",
                        notes: "",
                        isTrusted: true,
                        firstSeen: now,
                        lastSeen: now
                    )
                }
            }

            if let data = try? encoder.encode(Array(map.values).sorted { $0.mac < $1.mac }) {
                try? data.write(to: devicesURL, options: .atomic)
            }
        }
    }

    // MARK: - Speed History

    func loadSpeedHistory() -> [SpeedTestRecord] {
        queue.sync {
            guard let data = try? Data(contentsOf: speedsURL),
                  let list = try? decoder.decode([SpeedTestRecord].self, from: data) else {
                return []
            }
            return list.sorted { $0.timestamp > $1.timestamp }
        }
    }

    func appendSpeedRecord(_ record: SpeedTestRecord) {
        queue.sync {
            var list = (try? Data(contentsOf: speedsURL))
                .flatMap { try? decoder.decode([SpeedTestRecord].self, from: $0) } ?? []
            list.insert(record, at: 0)
            if list.count > 200 {
                list = Array(list.prefix(200))
            }
            if let data = try? encoder.encode(list) {
                try? data.write(to: speedsURL, options: .atomic)
            }
        }
    }

    // MARK: - Router Config Snapshots

    func saveSnapshot(_ snapshot: WiFiConfigSnapshot) {
        queue.sync {
            let formatter = ISO8601DateFormatter()
            let safeDate = formatter.string(from: snapshot.timestamp).replacingOccurrences(of: ":", with: "-")
            let filename = "\(safeDate)_\(snapshot.band == .band5GHz ? "5GHz" : "24GHz")_\(snapshot.id.uuidString.prefix(6)).json"
            let url = snapshotsDir.appendingPathComponent(filename)
            if let data = try? encoder.encode(snapshot) {
                try? data.write(to: url, options: .atomic)
            }
        }
    }

    func loadSnapshots() -> [WiFiConfigSnapshot] {
        queue.sync {
            guard let urls = try? fileManager.contentsOfDirectory(at: snapshotsDir, includingPropertiesForKeys: nil) else {
                return []
            }
            let items = urls.compactMap { url -> WiFiConfigSnapshot? in
                guard url.pathExtension == "json",
                      let data = try? Data(contentsOf: url) else { return nil }
                return try? decoder.decode(WiFiConfigSnapshot.self, from: data)
            }
            return items.sorted { $0.timestamp > $1.timestamp }
        }
    }

    // MARK: - Audit Log

    func loadAuditLog() -> [AuditEntry] {
        queue.sync {
            guard let data = try? Data(contentsOf: auditURL),
                  let entries = try? decoder.decode([AuditEntry].self, from: data) else {
                return []
            }
            return entries.sorted { $0.timestamp > $1.timestamp }
        }
    }

    func appendAudit(action: String, details: String, succeeded: Bool) {
        queue.sync {
            var list = (try? Data(contentsOf: auditURL))
                .flatMap { try? decoder.decode([AuditEntry].self, from: $0) } ?? []
            list.insert(AuditEntry(id: UUID(), timestamp: Date(), action: action, details: details, succeeded: succeeded), at: 0)
            if list.count > 300 {
                list = Array(list.prefix(300))
            }
            if let data = try? encoder.encode(list) {
                try? data.write(to: auditURL, options: .atomic)
            }
        }
    }
}
