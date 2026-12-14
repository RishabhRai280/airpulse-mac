import Darwin
import Foundation

struct DiscoveredLANHost: Sendable {
    let mac: String
    let ipAddress: String
    let hostname: String
    let isSelfMac: Bool
    let isGateway: Bool
}

enum LocalLANScanner {
    static func normalizeMAC(_ raw: String) -> String {
        let parts = raw
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
            .replacingOccurrences(of: "-", with: ":")
            .split(separator: ":")
        guard parts.count == 6 else { return raw.lowercased() }
        return parts.map { part in
            part.count == 1 ? "0\(part)" : String(part)
        }.joined(separator: ":")
    }

    static func parseARPOutput(_ output: String) -> [(ip: String, mac: String, interface: String)] {
        var entries: [(String, String, String)] = []
        for line in output.split(whereSeparator: \.isNewline) {
            let text = String(line)
            // Example: ? (192.168.1.74) at 2:00:00:aa:bb:cc on en0 ifscope [ethernet]
            guard let lparen = text.firstIndex(of: "("),
                  let rparen = text.firstIndex(of: ")"),
                  lparen < rparen else { continue }
            let ip = String(text[text.index(after: lparen)..<rparen])

            guard let atRange = text.range(of: " at "),
                  let onRange = text.range(of: " on ", range: atRange.upperBound..<text.endIndex) else {
                continue
            }
            let rawMac = String(text[atRange.upperBound..<onRange.lowerBound]).trimmingCharacters(in: .whitespaces)
            if rawMac == "(incomplete)" || rawMac == "ff:ff:ff:ff:ff:ff" || !rawMac.contains(":") {
                continue
            }

            let afterOn = text[onRange.upperBound...]
            let iface = String(afterOn.split(separator: " ").first ?? "")
            let mac = normalizeMAC(rawMac)

            // Skip multicast / broadcast IPv4 addresses
            if ip.hasPrefix("224.") || ip.hasPrefix("239.") || ip == "255.255.255.255" || ip.hasSuffix(".255") {
                continue
            }
            entries.append((ip, mac, iface))
        }
        return entries
    }

    static func scanCurrentSubnet(gatewayIP: String?, preferredInterface: String? = nil) async -> [DiscoveredLANHost] {
        let info = currentWiFiInterfaceInfo(preferredInterface: preferredInterface)
        guard let localIP = info.ip else {
            return []
        }
        async let bonjourTask = BonjourDiscovery.discover(timeoutSeconds: 0.9)
        triggerSubnetARP(localIP: localIP)
        try? await Task.sleep(nanoseconds: 550_000_000)

        let bonjourHits = await bonjourTask
        let arpText = runARP()
        var byMAC: [String: DiscoveredLANHost] = [:]

        if let selfMAC = info.mac {
            let mac = normalizeMAC(selfMAC)
            let localName = Host.current().localizedName ?? ProcessInfo.processInfo.hostName
            byMAC[mac] = DiscoveredLANHost(
                mac: mac,
                ipAddress: localIP,
                hostname: localName,
                isSelfMac: true,
                isGateway: false
            )
        }

        let parsed = parseARPOutput(arpText)
        let targetIface = info.interfaceName ?? "en0"
        let filtered = parsed.filter { $0.interface.isEmpty || $0.interface == targetIface }

        let resolvedNames = await resolveHostnames(ips: filtered.map(\.ip))

        for entry in filtered {
            let isGw = (gatewayIP != nil && entry.ip == gatewayIP)
            let existing = byMAC[entry.mac]
            let bonjour = bonjourHits[entry.ip]
            let ptrName = resolvedNames[entry.ip]
            let resolved: String
            if let bonjour {
                resolved = "\(bonjour.friendlyName) (\(bonjour.serviceLabel))"
            } else if let ptrName {
                resolved = ptrName
            } else {
                resolved = isGw ? "Router Gateway" : ""
            }
            if existing == nil || existing?.hostname.isEmpty == true {
                byMAC[entry.mac] = DiscoveredLANHost(
                    mac: entry.mac,
                    ipAddress: entry.ip,
                    hostname: resolved,
                    isSelfMac: existing?.isSelfMac ?? false,
                    isGateway: isGw
                )
            }
        }

        return Array(byMAC.values).sorted { a, b in
            if a.isSelfMac != b.isSelfMac { return a.isSelfMac }
            if a.isGateway != b.isGateway { return a.isGateway }
            return a.ipAddress.compare(b.ipAddress, options: .numeric) == .orderedAscending
        }
    }

    // MARK: - Interface & Subnet Probing

    private static func currentWiFiInterfaceInfo(preferredInterface: String? = nil) -> (interfaceName: String?, ip: String?, mac: String?) {
        var ifaddrPtr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddrPtr) == 0, let first = ifaddrPtr else {
            return (nil, nil, nil)
        }
        defer { freeifaddrs(ifaddrPtr) }

        var ipv4ByIface: [String: String] = [:]
        var macByIface: [String: String] = [:]

        var cur: UnsafeMutablePointer<ifaddrs>? = first
        while let ptr = cur {
            let flags = Int32(ptr.pointee.ifa_flags)
            let isUp = (flags & IFF_UP) != 0 && (flags & IFF_LOOPBACK) == 0
            if isUp, let sa = ptr.pointee.ifa_addr {
                let name = String(cString: ptr.pointee.ifa_name)
                if sa.pointee.sa_family == UInt8(AF_INET) {
                    var hostBuf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                    if getnameinfo(sa, socklen_t(sa.pointee.sa_len), &hostBuf, socklen_t(hostBuf.count), nil, 0, NI_NUMERICHOST) == 0 {
                        let ip = String(cString: hostBuf)
                        if !ip.hasPrefix("169.254.") {
                            ipv4ByIface[name] = ip
                        }
                    }
                } else if sa.pointee.sa_family == UInt8(AF_LINK) {
                    sa.withMemoryRebound(to: sockaddr_dl.self, capacity: 1) { sdl in
                        let alen = Int(sdl.pointee.sdl_alen)
                        let nlen = Int(sdl.pointee.sdl_nlen)
                        if alen == 6 {
                            let bytes = withUnsafePointer(to: &sdl.pointee.sdl_data) { dataPtr in
                                UnsafeRawPointer(dataPtr).advanced(by: nlen).assumingMemoryBound(to: UInt8.self)
                            }
                            let mac = (0..<6).map { String(format: "%02x", bytes[$0]) }.joined(separator: ":")
                            macByIface[name] = mac
                        }
                    }
                }
            }
            cur = ptr.pointee.ifa_next
        }

        // Prefer active default-route interface if known, else en0, else first active IPv4 interface
        if let preferred = preferredInterface, let ip = ipv4ByIface[preferred] {
            return (preferred, ip, macByIface[preferred])
        }
        if let ip = ipv4ByIface["en0"] {
            return ("en0", ip, macByIface["en0"])
        }
        if let firstIface = ipv4ByIface.keys.sorted().first, let ip = ipv4ByIface[firstIface] {
            return (firstIface, ip, macByIface[firstIface])
        }
        return (nil, nil, nil)
    }

    private static func triggerSubnetARP(localIP: String) {
        let octets = localIP.split(separator: ".")
        guard octets.count == 4 else { return }
        let prefix = "\(octets[0]).\(octets[1]).\(octets[2])"

        let fd = Darwin.socket(AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else { return }
        defer { Darwin.close(fd) }

        var one: Int32 = 1
        _ = Darwin.fcntl(fd, F_SETFL, O_NONBLOCK)
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &one, socklen_t(MemoryLayout<Int32>.size))

        let payload: [UInt8] = [0]
        for host in 1...254 {
            let targetIP = "\(prefix).\(host)"
            if targetIP == localIP { continue }
            var addr = sockaddr_in()
            addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            addr.sin_family = sa_family_t(AF_INET)
            addr.sin_port = UInt16(9).bigEndian
            addr.sin_addr = in_addr(s_addr: inet_addr(targetIP))

            _ = payload.withUnsafeBytes { buf in
                withUnsafePointer(to: &addr) { ptr in
                    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                        Darwin.sendto(fd, buf.baseAddress, buf.count, 0, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
                    }
                }
            }
        }
    }

    private static func runARP() -> String {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/sbin/arp")
        proc.arguments = ["-an"]
        let pipe = Pipe()
        proc.standardOutput = pipe
        proc.standardError = Pipe()
        do {
            try proc.run()
            proc.waitUntilExit()
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            return String(decoding: data, as: UTF8.self)
        } catch {
            return ""
        }
    }

    private static func resolveHostnames(ips: [String]) async -> [String: String] {
        await withTaskGroup(of: (String, String?).self) { group in
            for ip in ips.prefix(40) {
                group.addTask {
                    let name = reverseLookup(ip: ip)
                    return (ip, name)
                }
            }
            var map: [String: String] = [:]
            for await (ip, name) in group {
                if let name, !name.isEmpty {
                    map[ip] = name
                }
            }
            return map
        }
    }

    private static func reverseLookup(ip: String) -> String? {
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        guard inet_pton(AF_INET, ip, &addr.sin_addr) == 1 else { return nil }

        var hostBuf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        let res = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                getnameinfo(sa, socklen_t(MemoryLayout<sockaddr_in>.size), &hostBuf, socklen_t(hostBuf.count), nil, 0, NI_NAMEREQD)
            }
        }
        guard res == 0 else { return nil }
        let name = String(cString: hostBuf)
            .replacingOccurrences(of: ".local", with: "")
            .trimmingCharacters(in: CharacterSet(charactersIn: "."))
        return (name.isEmpty || name == ip) ? nil : name
    }
}
