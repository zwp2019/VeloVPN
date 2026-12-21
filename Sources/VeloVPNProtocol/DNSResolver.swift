import Foundation
import Darwin

public enum DNSResolver {
    private static let fallbackServers = ["223.5.5.5", "119.29.29.29", "8.8.8.8"]

    public static func isIPv4Literal(_ host: String) -> Bool {
        var v4 = in_addr()
        return inet_pton(AF_INET, host, &v4) == 1
    }

    public static func isIPLiteral(_ host: String) -> Bool {
        if isIPv4Literal(host) { return true }
        var v6 = in6_addr()
        if inet_pton(AF_INET6, host, &v6) == 1 { return true }
        return false
    }

    /// Extracts the parent DNS domain for scoped /etc/resolver configuration (e.g. "vpn.corp.com" -> "corp.com").
    public static func extractBaseDomain(from host: String) -> String? {
        let trimmed = host
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .trimmingCharacters(in: CharacterSet(charactersIn: "."))
            .lowercased()
        guard !trimmed.isEmpty, !isIPLiteral(trimmed) else { return nil }

        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyz0123456789.-")
        guard trimmed.unicodeScalars.allSatisfy({ allowed.contains($0) }),
              !trimmed.contains("..") else {
            return nil
        }

        let labels = trimmed.split(separator: ".").map(String.init)
        guard labels.count >= 2 else { return nil }
        for label in labels {
            if label.isEmpty || label.hasPrefix("-") || label.hasSuffix("-") {
                return nil
            }
        }

        if labels.count >= 3 {
            let multiPartSuffixes: Set<String> = [
                "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn",
                "co.uk", "org.uk", "ac.uk", "gov.uk",
                "co.jp", "ne.jp", "or.jp",
                "com.hk", "com.tw", "com.sg", "com.au"
            ]
            let tail2 = "\(labels[labels.count - 2]).\(labels[labels.count - 1])"
            if multiPartSuffixes.contains(tail2) {
                return labels.suffix(3).joined(separator: ".")
            }
            return labels.suffix(2).joined(separator: ".")
        }

        return labels.joined(separator: ".")
    }

    /// Detects RFC 2544 benchmark range (198.18.0.0/15), widely used as Fake-IP by proxy TUN apps (e.g. Clash/mihomo/Surge).
    public static func isFakeIPv4(_ ip: String) -> Bool {
        let parts = ip.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4,
              let a = UInt8(parts[0]),
              let b = UInt8(parts[1]),
              UInt8(parts[2]) != nil,
              UInt8(parts[3]) != nil else {
            return false
        }
        return a == 198 && (b == 18 || b == 19)
    }

    public static func resolveHost(
        _ host: String,
        log: ((String, String) -> Void)? = nil
    ) -> (connectHost: String, usedFallbackServer: String?) {
        let trimmed = host.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty || isIPLiteral(trimmed) {
            return (trimmed, nil)
        }

        // 1. Try system DNS with a strict 2.5s timeout so unreachable corporate DNS doesn't hang forever
        let sysIP = resolveWithSystem(trimmed, timeout: 2.5)
        if let sysIP = sysIP, !isFakeIPv4(sysIP) {
            return (sysIP, nil)
        }

        if let fakeIP = sysIP {
            log?("WARN", "检测到系统 DNS 返回了 Fake-IP (\(fakeIP))（可能是代理软件 TUN 模式接管），尝试绕过并解析真实 IP…")
        } else {
            log?("WARN", "系统 DNS 解析 \(trimmed) 超时或失败，尝试备用 DNS…")
        }

        // 2. Build fallback DNS list: local default gateway first (bypasses TUN proxy), then public DNS
        var servers: [String] = []
        if let gw = defaultGatewayIPv4(), isIPLiteral(gw), !isFakeIPv4(gw) {
            servers.append(gw)
        }
        for s in fallbackServers where !servers.contains(s) {
            servers.append(s)
        }

        for server in servers {
            if let ip = queryUDP(host: trimmed, server: server, timeout: 2.0) {
                if isFakeIPv4(ip) {
                    log?("WARN", "备用 DNS (\(server)) 仍返回 Fake-IP (\(ip))，继续尝试下一个…")
                    continue
                }
                log?("INFO", "备用 DNS (\(server)) 解析成功: \(trimmed) -> \(ip)")
                return (ip, server)
            }
        }

        if let fakeIP = sysIP {
            log?("WARN", "未能绕过 Fake-IP 解析出 \(trimmed) 的真实 IP，将继续使用 \(fakeIP)（不会强行绑定物理网关路由）")
            return (fakeIP, nil)
        }

        log?("WARN", "备用 DNS 均未能解析 \(trimmed)，继续使用原域名尝试连接")
        return (trimmed, nil)
    }

    public static func defaultGatewayIPv4() -> String? {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/sbin/route")
        proc.arguments = ["-n", "get", "default"]
        let outPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = Pipe()
        do {
            try proc.run()
            proc.waitUntilExit()
        } catch {
            return nil
        }
        let data = outPipe.fileHandleForReading.readDataToEndOfFile()
        guard let text = String(data: data, encoding: .utf8) else { return nil }
        for line in text.split(separator: "\n") {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("gateway:") {
                let gw = trimmed.dropFirst("gateway:".count).trimmingCharacters(in: .whitespaces)
                if !gw.isEmpty { return gw }
            }
        }
        return nil
    }

    private static func resolveWithSystem(_ host: String, timeout: TimeInterval) -> String? {
        final class ResultBox {
            let lock = NSLock()
            var value: String?
        }
        let box = ResultBox()
        let sem = DispatchSemaphore(value: 0)

        DispatchQueue.global(qos: .utility).async {
            var hints = addrinfo()
            hints.ai_family = AF_INET
            hints.ai_socktype = SOCK_STREAM
            var res: UnsafeMutablePointer<addrinfo>?
            let status = getaddrinfo(host, nil, &hints, &res)
            if status == 0, let first = res {
                defer { freeaddrinfo(res) }
                if let sa = first.pointee.ai_addr {
                    var addr4 = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr }
                    var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                    if inet_ntop(AF_INET, &addr4, &buf, socklen_t(INET_ADDRSTRLEN)) != nil {
                        box.lock.lock()
                        box.value = String(cString: buf)
                        box.lock.unlock()
                    }
                }
            }
            sem.signal()
        }

        if sem.wait(timeout: .now() + timeout) == .timedOut {
            return nil
        }
        box.lock.lock()
        defer { box.lock.unlock() }
        return box.value
    }

    /// Build a standard RFC 1035 DNS A-record query packet.
    public static func buildDNSQuery(host: String, id: UInt16) -> Data {
        var packet = Data()
        // Header: ID, Flags (RD=1), QDCOUNT=1, ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
        packet.append(UInt8((id >> 8) & 0xFF))
        packet.append(UInt8(id & 0xFF))
        packet.append(contentsOf: [0x01, 0x00]) // RD=1
        packet.append(contentsOf: [0x00, 0x01]) // QDCOUNT=1
        packet.append(contentsOf: [0x00, 0x00]) // ANCOUNT=0
        packet.append(contentsOf: [0x00, 0x00]) // NSCOUNT=0
        packet.append(contentsOf: [0x00, 0x00]) // ARCOUNT=0

        // QNAME labels
        let labels = host.trimmingCharacters(in: CharacterSet(charactersIn: ".")).split(separator: ".")
        for label in labels {
            let bytes = Array(label.utf8)
            guard !bytes.isEmpty && bytes.count <= 63 else { continue }
            packet.append(UInt8(bytes.count))
            packet.append(contentsOf: bytes)
        }
        packet.append(0x00) // terminator
        // QTYPE = A (1), QCLASS = IN (1)
        packet.append(contentsOf: [0x00, 0x01, 0x00, 0x01])
        return packet
    }

    /// Parse the first IPv4 A record from an RFC 1035 DNS response.
    public static func parseDNSARecord(response data: Data, expectedID: UInt16) -> String? {
        let bytes = Array(data)
        guard bytes.count >= 12 else { return nil }
        let respID = (UInt16(bytes[0]) << 8) | UInt16(bytes[1])
        guard respID == expectedID else { return nil }
        // Must be a response (QR=1) and RCODE == 0
        guard (bytes[2] & 0x80) != 0, (bytes[3] & 0x0F) == 0 else { return nil }

        let qdCount = Int((UInt16(bytes[4]) << 8) | UInt16(bytes[5]))
        let anCount = Int((UInt16(bytes[6]) << 8) | UInt16(bytes[7]))
        guard anCount > 0 else { return nil }

        var cursor = 12
        for _ in 0..<qdCount {
            guard let next = skipDNSName(bytes, from: cursor) else { return nil }
            cursor = next + 4 // QTYPE + QCLASS
            if cursor > bytes.count { return nil }
        }

        for _ in 0..<anCount {
            guard let next = skipDNSName(bytes, from: cursor) else { return nil }
            cursor = next
            guard cursor + 10 <= bytes.count else { return nil }
            let rrType = (UInt16(bytes[cursor]) << 8) | UInt16(bytes[cursor + 1])
            let rrClass = (UInt16(bytes[cursor + 2]) << 8) | UInt16(bytes[cursor + 3])
            let rdLen = Int((UInt16(bytes[cursor + 8]) << 8) | UInt16(bytes[cursor + 9]))
            cursor += 10
            guard cursor + rdLen <= bytes.count else { return nil }
            if rrType == 1 && rrClass == 1 && rdLen == 4 {
                return "\(bytes[cursor]).\(bytes[cursor + 1]).\(bytes[cursor + 2]).\(bytes[cursor + 3])"
            }
            cursor += rdLen
        }
        return nil
    }

    private static func skipDNSName(_ bytes: [UInt8], from start: Int) -> Int? {
        var idx = start
        var steps = 0
        while idx < bytes.count && steps < 128 {
            let len = bytes[idx]
            if len == 0 {
                return idx + 1
            }
            if (len & 0xC0) == 0xC0 {
                // Compression pointer (2 bytes)
                guard idx + 1 < bytes.count else { return nil }
                return idx + 2
            }
            if (len & 0xC0) != 0 {
                return nil
            }
            idx += 1 + Int(len)
            steps += 1
        }
        return nil
    }

    private static func queryUDP(host: String, server: String, timeout: TimeInterval) -> String? {
        let fd = Darwin.socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { return nil }
        defer { Darwin.close(fd) }

        var tv = timeval(
            tv_sec: Int(timeout),
            tv_usec: Int32((timeout - floor(timeout)) * 1_000_000)
        )
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = UInt16(53).bigEndian
        guard inet_pton(AF_INET, server, &addr.sin_addr) == 1 else {
            return nil
        }

        let queryID = UInt16.random(in: 1...UInt16.max)
        let query = buildDNSQuery(host: host, id: queryID)
        let sent = query.withUnsafeBytes { rawBuf -> ssize_t in
            guard let base = rawBuf.baseAddress else { return -1 }
            return withUnsafePointer(to: &addr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.sendto(fd, base, rawBuf.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }
        guard sent == query.count else { return nil }

        var recvBuf = [UInt8](repeating: 0, count: 512)
        let n = Darwin.recv(fd, &recvBuf, recvBuf.count, 0)
        guard n >= 12 else { return nil }
        return parseDNSARecord(response: Data(recvBuf[0..<n]), expectedID: queryID)
    }
}
