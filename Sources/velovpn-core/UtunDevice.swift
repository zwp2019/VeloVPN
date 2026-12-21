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

    public func configure(
        vip: String,
        mtu: Int = 1300,
        routes: [String],
        gatewayIP: String? = nil,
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

        // Pin VPN gateway IP to the original default router so broad routes never loop the tunnel into itself
        if let gwIP = gatewayIP, !gwIP.isEmpty,
           let defaultRouter = DNSResolver.defaultGatewayIPv4() {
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
        return added
    }

    /// Blocking read returning raw IPv4 packet (strips 4-byte BSD AF_INET header).
    /// Returns nil when device is closed or EOF.
    public func readIPv4Packet() -> Data? {
        var buffer = [UInt8](repeating: 0, count: 65540)
        while true {
            lock.lock()
            let currentFD = fd
            lock.unlock()
            if currentFD < 0 { return nil }

            let n = Darwin.read(currentFD, &buffer, buffer.count)
            if n < 0 {
                if errno == EINTR { continue }
                return nil
            }
            if n < 4 { return nil }

            // Check 4-byte big-endian AF_INET family header (00 00 00 02)
            if buffer[0] == 0x00 && buffer[1] == 0x00 && buffer[2] == 0x00 && buffer[3] == 0x02 {
                return Data(buffer[4..<n])
            }
            // Ignore IPv6 or non-IPv4 packets
        }
    }

    public func writeIPv4Packet(_ ipv4: Data) {
        lock.lock()
        let currentFD = fd
        lock.unlock()
        guard currentFD >= 0, !ipv4.isEmpty else { return }

        var frame = Data(capacity: 4 + ipv4.count)
        frame.append(contentsOf: Self.afInetHeaderBE)
        frame.append(ipv4)
        frame.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return }
            _ = Darwin.write(currentFD, base, rawBuf.count)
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
        let bypassHost = gatewayBypassHost
        gatewayBypassHost = nil
        lock.unlock()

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
