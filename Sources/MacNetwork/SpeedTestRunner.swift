import Foundation

enum SpeedTestError: LocalizedError {
    case processFailed(String)
    case invalidOutput

    var errorDescription: String? {
        switch self {
        case .processFailed(let msg): return "Speed test failed: \(msg)"
        case .invalidOutput: return "Could not read speed test output."
        }
    }
}

private struct NetworkQualityJSON: Decodable {
    let base_rtt: Double?
    let dl_throughput: Double?
    let ul_throughput: Double?
    let responsiveness: Double?
    let interface_name: String?
    let test_endpoint: String?
}

enum SpeedTestRunner {
    static func run(bandLabel: String, quickMode: Bool = false) async throws -> SpeedTestRecord {
        try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                let process = Process()
                process.executableURL = URL(fileURLWithPath: "/usr/bin/networkQuality")
                process.arguments = quickMode ? ["-M", "8", "-c"] : ["-c"]

                let outPipe = Pipe()
                let errPipe = Pipe()
                process.standardOutput = outPipe
                process.standardError = errPipe

                do {
                    try process.run()
                    process.waitUntilExit()
                } catch {
                    continuation.resume(throwing: SpeedTestError.processFailed(error.localizedDescription))
                    return
                }

                let data = outPipe.fileHandleForReading.readDataToEndOfFile()
                let errData = errPipe.fileHandleForReading.readDataToEndOfFile()

                guard process.terminationStatus == 0 else {
                    let msg = String(data: errData, encoding: .utf8) ?? "Exit code \(process.terminationStatus)"
                    continuation.resume(throwing: SpeedTestError.processFailed(msg))
                    return
                }

                guard let parsed = try? JSONDecoder().decode(NetworkQualityJSON.self, from: data),
                      let dlBps = parsed.dl_throughput,
                      let ulBps = parsed.ul_throughput else {
                    continuation.resume(throwing: SpeedTestError.invalidOutput)
                    return
                }

                let rpm = parsed.responsiveness ?? 0
                let loadedMs = rpm > 0 ? (60_000.0 / rpm) : 0

                let record = SpeedTestRecord(
                    id: UUID(),
                    timestamp: Date(),
                    interfaceName: parsed.interface_name ?? "en0",
                    bandLabel: bandLabel,
                    downloadMbps: dlBps / 1_000_000.0,
                    uploadMbps: ulBps / 1_000_000.0,
                    idleLatencyMs: parsed.base_rtt ?? 0,
                    responsivenessRPM: rpm,
                    loadedLatencyMs: loadedMs,
                    endpoint: parsed.test_endpoint ?? "Apple Edge"
                )
                continuation.resume(returning: record)
            }
        }
    }
}
