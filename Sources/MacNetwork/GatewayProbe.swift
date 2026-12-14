import Foundation

struct PingResult: Sendable {
    let target: String
    let avgMs: Double
    let jitterMs: Double
    let packetLossPercent: Double
    let reachable: Bool
}

enum GatewayProbe {
    static func defaultRouteDetails() async -> (gateway: String?, interfaceName: String?) {
        guard let output = await runTextCommand("/sbin/route", args: ["-n", "get", "default"]) else {
            return (nil, nil)
        }
        var gateway: String?
        var interfaceName: String?
        for line in output.components(separatedBy: .newlines) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("gateway:") {
                let gw = trimmed.replacingOccurrences(of: "gateway:", with: "").trimmingCharacters(in: .whitespaces)
                if !gw.isEmpty { gateway = gw }
            } else if trimmed.hasPrefix("interface:") {
                let iface = trimmed.replacingOccurrences(of: "interface:", with: "").trimmingCharacters(in: .whitespaces)
                if !iface.isEmpty { interfaceName = iface }
            }
        }
        return (gateway, interfaceName)
    }

    static func defaultGateway() async -> String? {
        await defaultRouteDetails().gateway
    }

    static func isVPNActive() async -> Bool {
        guard let output = await runTextCommand("/usr/sbin/scutil", args: ["--nc", "list"]) else {
            return false
        }
        return output.components(separatedBy: .newlines).contains { line in
            line.contains("(Connected)")
        }
    }

    static func ping(host: String, count: Int = 5) async -> PingResult {
        guard let output = await runTextCommand("/sbin/ping", args: ["-c", "\(count)", "-t", "6", host]) else {
            return PingResult(target: host, avgMs: 0, jitterMs: 0, packetLossPercent: 100, reachable: false)
        }

        var loss = 100.0
        var avg = 0.0
        var stddev = 0.0

        for line in output.components(separatedBy: .newlines) {
            if line.contains("packet loss") {
                if let range = line.range(of: #"(\d+(\.\d+)?)% packet loss"#, options: .regularExpression) {
                    let numStr = String(line[range]).replacingOccurrences(of: "% packet loss", with: "")
                    loss = Double(numStr) ?? 100.0
                }
            }
            if line.contains("round-trip min/avg/max/stddev") {
                if let eq = line.split(separator: "=").last {
                    let nums = eq.trimmingCharacters(in: .whitespaces)
                        .replacingOccurrences(of: " ms", with: "")
                        .split(separator: "/")
                        .compactMap { Double($0) }
                    if nums.count == 4 {
                        avg = nums[1]
                        stddev = nums[3]
                    }
                }
            }
        }

        return PingResult(
            target: host,
            avgMs: avg,
            jitterMs: stddev,
            packetLossPercent: loss,
            reachable: loss < 100.0
        )
    }

    static func pingSingleMs(host: String) async -> Double? {
        guard !host.isEmpty,
              let output = await runTextCommand("/sbin/ping", args: ["-c", "1", "-t", "2", host]) else {
            return nil
        }
        if let range = output.range(of: #"time=([0-9]+(\.[0-9]+)?) ms"#, options: .regularExpression) {
            let token = String(output[range])
                .replacingOccurrences(of: "time=", with: "")
                .replacingOccurrences(of: " ms", with: "")
            return Double(token)
        }
        return nil
    }

    private static func runTextCommand(_ path: String, args: [String]) async -> String? {
        await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .utility).async {
                let proc = Process()
                proc.executableURL = URL(fileURLWithPath: path)
                proc.arguments = args
                let pipe = Pipe()
                proc.standardOutput = pipe
                proc.standardError = Pipe()
                do {
                    try proc.run()
                    proc.waitUntilExit()
                    let data = pipe.fileHandleForReading.readDataToEndOfFile()
                    continuation.resume(returning: String(data: data, encoding: .utf8))
                } catch {
                    continuation.resume(returning: nil)
                }
            }
        }
    }
}
