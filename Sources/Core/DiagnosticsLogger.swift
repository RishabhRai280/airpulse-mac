import Foundation
import os

enum DiagnosticLevel: String, Codable, Sendable {
    case info = "INFO"
    case fallback = "FALLBACK"
    case error = "ERROR"
}

enum EndpointHealthStatus: String, Codable, Sendable {
    case ok = "OK"
    case fallback = "Fallback"
    case failed = "Failed"
}

struct EndpointDiagnostic: Identifiable, Codable, Sendable, Equatable {
    let id: UUID
    let endpoint: String
    let label: String
    let status: EndpointHealthStatus
    let durationMs: Int
    let message: String
    let timestamp: Date

    init(
        endpoint: String,
        label: String,
        status: EndpointHealthStatus,
        durationMs: Int,
        message: String,
        timestamp: Date = Date()
    ) {
        self.id = UUID()
        self.endpoint = endpoint
        self.label = label
        self.status = status
        self.durationMs = durationMs
        self.message = message
        self.timestamp = timestamp
    }
}

struct DiagnosticLogEntry: Identifiable, Codable, Sendable {
    let id: UUID
    let timestamp: Date
    let level: DiagnosticLevel
    let category: String
    let message: String
    let reason: String
    let fallbackUsed: String?
}

final class DiagnosticsLogger: @unchecked Sendable {
    static let shared = DiagnosticsLogger()

    private let osLogger = Logger(subsystem: "local.homewifi.dashboard", category: "network")
    private let queue = DispatchQueue(label: "local.homewifi.diagnostics")
    private let encoder: JSONEncoder
    private let decoder: JSONDecoder

    private init() {
        encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601

        decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
    }

    private var logURL: URL {
        LocalDatabase.shared.appSupportDir.appendingPathComponent("diagnostics.json")
    }

    func record(
        level: DiagnosticLevel,
        category: String,
        message: String,
        reason: String = "",
        fallbackUsed: String? = nil
    ) {
        switch level {
        case .info:
            osLogger.info("[\(category, privacy: .public)] \(message, privacy: .public)")
        case .fallback:
            osLogger.warning("[\(category, privacy: .public)] FALLBACK: \(message, privacy: .public) | \(reason, privacy: .public)")
        case .error:
            osLogger.error("[\(category, privacy: .public)] ERROR: \(message, privacy: .public) | \(reason, privacy: .public)")
        }

        let entry = DiagnosticLogEntry(
            id: UUID(),
            timestamp: Date(),
            level: level,
            category: category,
            message: message,
            reason: reason,
            fallbackUsed: fallbackUsed
        )

        queue.sync {
            var entries = (try? Data(contentsOf: logURL))
                .flatMap { try? decoder.decode([DiagnosticLogEntry].self, from: $0) } ?? []
            entries.insert(entry, at: 0)
            if entries.count > 250 {
                entries = Array(entries.prefix(250))
            }
            if let data = try? encoder.encode(entries) {
                try? data.write(to: logURL, options: .atomic)
            }
        }
    }

    func loadRecent() -> [DiagnosticLogEntry] {
        queue.sync {
            guard let data = try? Data(contentsOf: logURL),
                  let entries = try? decoder.decode([DiagnosticLogEntry].self, from: data) else {
                return []
            }
            return entries.sorted { $0.timestamp > $1.timestamp }
        }
    }

    func clear() {
        queue.sync {
            try? FileManager.default.removeItem(at: logURL)
        }
    }
}
