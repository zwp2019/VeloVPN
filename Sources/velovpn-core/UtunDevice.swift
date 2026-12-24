import Foundation
import Darwin
import VeloVPNProtocol

public enum UtunError: LocalizedError {
    case socketFailed(Int32)
    case ioctlFailed(Int32)
    case connectFailed(Int32)
    case ifnameFailed(Int32)
    case commandFailed(String, Int32, String)

    public var errorDescription: String? {
        switch self {
        case .socketFailed(let err):
            return "创建 utun 控制套接字失败: \(String(cString: strerror(err))) (\(err))"
        case .ioctlFailed(let err):
            return "获取 utun_control ID 失败: \(String(cString: strerror(err))) (\(err))"
        case .connectFailed(let err):
            return "连接 utun 内核接口失败: \(String(cString: strerror(err))) (\(err))（请确认使用管理员权限运行）"
        case .ifnameFailed(let err):
            return "获取 utun 网卡名称失败: \(String(cString: strerror(err))) (\(err))"
        case .commandFailed(let cmd, let status, let stderr):
            return "系统命令失败 (\(cmd), exit=\(status)): \(stderr)"
        }
    }
}

public final class UtunDevice {
    private static let utunControlName = "com.apple.net.utun_control"
    private static let sysprotoControl: Int32 = 2
    private static let utunOptIfname: Int32 = 2
    // #define CTLIOCGINFO _IOWR('N', 3, struct ctl_info) -> 0xc0644e03 on macOS
    private static let ctlIOCGInfo: UInt = 0xc0644e03
    private static let afInetHeaderBE: [UInt8] = [0x00, 0x00, 0x00, 0x02]

    private let lock = NSLock()
    private var fd: Int32 = -1
    public private(set) var interfaceName: String = ""
    private var installedRoutes: [String] = []
    private var installedResolverFiles: [String] = []
    private var readBuffer = [UInt8](repeating: 0, count: 65540)
    private var gatewayBypassHost: String?
    private var tornDown = false

    public init() {}

    public func open() throws -> String {
        let sock = Darwin.socket(PF_SYSTEM, SOCK_DGRAM, Self.sysprotoControl)
        guard sock >= 0 else {
            throw UtunError.socketFailed(errno)
        }

        var info = ctl_info()
        withUnsafeMutableBytes(of: &info.ctl_name) { ptr in
            let nameBytes = Array(Self.utunControlName.utf8)
            for i in 0..<min(nameBytes.count, ptr.count - 1) {
                ptr[i] = nameBytes[i]
            }
        }

        if ioctl(sock, Self.ctlIOCGInfo, &info) != 0 {
            let err = errno
            Darwin.close(sock)
            throw UtunError.ioctlFailed(err)
        }

        var addr = sockaddr_ctl()
        addr.sc_len = UInt8(MemoryLayout<sockaddr_ctl>.size)
        addr.sc_family = UInt8(AF_SYSTEM)
        addr.ss_sysaddr = UInt16(AF_SYS_CONTROL)
        addr.sc_id = info.ctl_id
        addr.sc_unit = 0 // kernel chooses next available utunN

        let connectRes = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(sock, $0, socklen_t(MemoryLayout<sockaddr_ctl>.size))
            }
        }
        guard connectRes == 0 else {
            let err = errno
            Darwin.close(sock)
            throw UtunError.connectFailed(err)
        }

        var ifnameBuf = [CChar](repeating: 0, count: Int(IFNAMSIZ))
        var ifnameLen = socklen_t(ifnameBuf.count)
        let optRes = getsockopt(sock, Self.sysprotoControl, Self.utunOptIfname, &ifnameBuf, &ifnameLen)
        guard optRes == 0 else {
            let err = errno
            Darwin.close(sock)
            throw UtunError.ifnameFailed(err)
        }

        let name = String(cString: ifnameBuf)
        lock.lock()
        self.fd = sock
        self.interfaceName = name
        self.tornDown = false
        lock.unlock()
        return name
    }

    /// Pins the real VPN gateway IP to the physical default router so TUN proxies / broad routes
    /// neither intercept nor break the tunnel socket. Safe to call before opening TLS sockets.
    public func pinGatewayBypassRoute(gatewayIP: String?, log: ((String, String) -> Void)? = nil) {
        guard let gwIP = gatewayIP, !gwIP.isEmpty else { return }

        lock.lock()
        let alreadyPinned = (gatewayBypassHost == gwIP)
        lock.unlock()
        if alreadyPinned { return }

        if DNSResolver.isFakeIPv4(gwIP) {
            log?("WARN", "跳过为 Fake-IP 网关 (\(gwIP)) 添加直连保护路由，避免中断代理 TUN 转发")
            return
        }

        guard let defaultRouter = DNSResolver.defaultGatewayIPv4(), !defaultRouter.isEmpty else {
            return
        }
        if DNSResolver.isFakeIPv4(defaultRouter) {
            log?("WARN", "当前默认网关为 Fake-IP (\(defaultRouter))，跳过添加直连保护路由")
            return
        }

        do {
            try Self.runCommand("/sbin/route", ["-n", "add", "-host", gwIP, defaultRouter])
            lock.lock()
            gatewayBypassHost = gwIP
            lock.unlock()
            log?("INFO", "已保护网关直连路由: \(gwIP)/32 -> \(defaultRouter)")
        } catch {
            // Non-fatal if host route already exists
            log?("WARN", "添加网关直连保护路由跳过 (\(gwIP)): \(error.localizedDescription)")
        }
    }

    public func configure(
        vip: String,
        mtu: Int = 1300,
        routes: [String],
        gatewayIP: String? = nil,
        dnsServers: [String] = [],
        dnsDomains: [String] = [],
        log: ((String, String) -> Void)? = nil
    ) throws -> [String] {
        guard !interfaceName.isEmpty else {
            throw UtunError.connectFailed(EBADF)
        }

        // Bring up point-to-point interface (Huawei SVN tunnel MTU is ~1300)
        try Self.runCommand(
            "/sbin/ifconfig",
            [interfaceName, "inet", vip, vip, "netmask", "255.255.255.255", "mtu", "\(mtu)", "up"]
        )
        log?("INFO", "已配置虚拟网卡 \(interfaceName): \(vip)/32 (MTU \(mtu))")

        // Ensure VPN gateway IP is pinned to the original default router (no-op if already pinned before connect)
        pinGatewayBypassRoute(gatewayIP: gatewayIP, log: log)

        var added: [String] = []
        var seen = Set<String>()
        for raw in routes {
            guard let parsed = CIDRRoute.parse(raw) else {
                log?("WARN", "忽略无效的分流网段: \(raw)")
                continue
            }
            if parsed.normalized == "0.0.0.0/0" {
                log?("WARN", "已忽略全局默认路由 0.0.0.0/0（仅分流内网网段，避免影响外网访问）")
                continue
            }
            if seen.contains(parsed.normalized) {
                continue
            }
            seen.insert(parsed.normalized)
            do {
                try Self.runCommand("/sbin/route", ["-n", "add", "-net", parsed.normalized, "-interface", interfaceName])
                added.append(parsed.normalized)
                lock.lock()
                installedRoutes.append(parsed.normalized)
                lock.unlock()
                log?("INFO", "已添加路由: \(parsed.normalized) -> \(interfaceName)")
            } catch {
                log?("WARN", "添加路由 \(parsed.normalized) 失败: \(error.localizedDescription)")
            }
        }

        configureScopedDNS(dnsServers: dnsServers, dnsDomains: dnsDomains, log: log)
        return added
    }

    /// Configures macOS scoped resolvers (/etc/resolver/<domain>) so corporate domains resolve via gateway DNS over utun,
    /// bypassing public DNS and proxy TUN Fake-IP (e.g. Clash Verge 198.18.0.0/15).
    private func configureScopedDNS(dnsServers: [String], dnsDomains: [String], log: ((String, String) -> Void)?) {
        let validServers = dnsServers.filter {
            DNSResolver.isIPv4Literal($0) && $0 != "0.0.0.0" && !DNSResolver.isFakeIPv4($0)
        }
        guard !validServers.isEmpty else {
            if !dnsDomains.isEmpty {
                log?("WARN", "网关未下发有效的内部 DNS，内网域名可能无法解析（如 Clash Fake-IP 开启，请检查网关 DNS）")
            }
            return
        }
        guard !dnsDomains.isEmpty else { return }

        let resolverDir = "/etc/resolver"
        let fm = FileManager.default
        if !fm.fileExists(atPath: resolverDir) {
            do {
                try fm.createDirectory(atPath: resolverDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o755])
            } catch {
                log?("WARN", "创建 /etc/resolver 目录失败: \(error.localizedDescription)")
                return
            }
        }

        var contentLines = ["# Managed by VeloVPN (auto-removed on disconnect)"]
        for server in validServers {
            contentLines.append("nameserver \(server)")
        }
        let content = contentLines.joined(separator: "\n") + "\n"

        var installedAny = false
        var seenDomains = Set<String>()
        for rawDomain in dnsDomains {
            guard let domain = DNSResolver.extractBaseDomain(from: rawDomain), !seenDomains.contains(domain) else {
                continue
            }
            seenDomains.insert(domain)
            let path = "\(resolverDir)/\(domain)"
            if fm.fileExists(atPath: path) {
                log?("WARN", "跳过分域 DNS \(path)：文件已存在，避免覆盖用户配置")
                continue
            }
            do {
                try content.write(toFile: path, atomically: true, encoding: .utf8)
                chmod(path, 0o644)
                lock.lock()
                installedResolverFiles.append(path)
                lock.unlock()
                installedAny = true
                log?("INFO", "已配置分域 DNS (*.\(domain)) -> \(validServers.joined(separator: ", "))")
            } catch {
                log?("WARN", "写入分域 DNS \(path) 失败: \(error.localizedDescription)")
            }
        }

        if installedAny {
            _ = try? Self.runCommand("/usr/bin/dscacheutil", ["-flushcache"])
        }
    }

    /// Blocking read returning raw IPv4 packet (strips 4-byte BSD AF_INET header).
    /// Reuses an internal buffer to avoid a 64 KB allocation per packet.
    /// Returns nil when device is closed or EOF.
    public func readIPv4Packet() -> Data? {
        while true {
            lock.lock()
            let currentFD = fd
            lock.unlock()
            if currentFD < 0 { return nil }

            let n = Darwin.read(currentFD, &readBuffer, readBuffer.count)
            if n < 0 {
                if errno == EINTR { continue }
                return nil
            }
            if n < 4 { return nil }

            // Check 4-byte big-endian AF_INET family header (00 00 00 02)
            if readBuffer[0] == 0x00 && readBuffer[1] == 0x00 && readBuffer[2] == 0x00 && readBuffer[3] == 0x02 {
                return Data(readBuffer[4..<n])
            }
            // Ignore IPv6 or non-IPv4 packets
        }
    }

    public func writeIPv4Packet(_ ipv4: Data) {
        lock.lock()
        let currentFD = fd
        lock.unlock()
        guard currentFD >= 0, !ipv4.isEmpty else { return }

        var header: [UInt8] = Self.afInetHeaderBE
        header.withUnsafeMutableBytes { hdrBuf in
            ipv4.withUnsafeBytes { pktBuf in
                guard let hdrBase = hdrBuf.baseAddress,
                      let pktBase = pktBuf.baseAddress else { return }
                var iov = [
                    iovec(iov_base: hdrBase, iov_len: hdrBuf.count),
                    iovec(iov_base: UnsafeMutableRawPointer(mutating: pktBase), iov_len: pktBuf.count)
                ]
                _ = Darwin.writev(currentFD, &iov, 2)
            }
        }
    }

    public func teardown(log: ((String, String) -> Void)? = nil) {
        lock.lock()
        if tornDown {
            lock.unlock()
            return
        }
        tornDown = true
        let currentFD = fd
        fd = -1
        let ifname = interfaceName
        let routesToDelete = installedRoutes
        installedRoutes.removeAll()
        let resolversToDelete = installedResolverFiles
        installedResolverFiles.removeAll()
        let bypassHost = gatewayBypassHost
        gatewayBypassHost = nil
        lock.unlock()

        var removedResolver = false
        for path in resolversToDelete {
            if unlink(path) == 0 {
                removedResolver = true
                log?("INFO", "已移除分域 DNS: \(path)")
            }
        }
        if removedResolver {
            _ = try? Self.runCommand("/usr/bin/dscacheutil", ["-flushcache"])
        }

        for cidr in routesToDelete.reversed() {
            do {
                try Self.runCommand("/sbin/route", ["-n", "delete", "-net", cidr, "-interface", ifname])
                log?("INFO", "已移除路由: \(cidr)")
            } catch {
                // Best-effort cleanup
            }
        }

        if let host = bypassHost {
            _ = try? Self.runCommand("/sbin/route", ["-n", "delete", "-host", host])
            log?("INFO", "已移除网关直连保护路由: \(host)/32")
        }

        if !ifname.isEmpty {
            _ = try? Self.runCommand("/sbin/ifconfig", [ifname, "down"])
        }

        if currentFD >= 0 {
            Darwin.close(currentFD)
        }
    }

    deinit {
        teardown()
    }

    private static func runCommand(_ executable: String, _ args: [String]) throws {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: executable)
        proc.arguments = args
        let stderrPipe = Pipe()
        proc.standardError = stderrPipe
        proc.standardOutput = Pipe()
        try proc.run()
        proc.waitUntilExit()
        if proc.terminationStatus != 0 {
            let errData = stderrPipe.fileHandleForReading.readDataToEndOfFile()
            let errStr = String(data: errData, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            throw UtunError.commandFailed("\(executable) \(args.joined(separator: " "))", proc.terminationStatus, errStr)
        }
    }
}
