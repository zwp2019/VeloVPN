import Foundation
import Darwin
import AppKit
import VeloVPNProtocol

public struct LogEntry: Identifiable, Equatable {
    public let id = UUID()
    public let timestamp: Date
    public let level: String
    public let message: String

    public var formattedTime: String {
        Self.formatter.string(from: timestamp)
    }

    private static let formatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "HH:mm:ss"
        return f
    }()
}

@MainActor
public final class TunnelManager: ObservableObject {
    public nonisolated static let helperSocketPath = "/var/run/velovpn-helper.sock"
    public nonisolated static let legacyHelperSocketPath = "/var/run/univpn-helper.sock"
    public nonisolated static let helperInstallPath = "/Library/PrivilegedHelperTools/com.local.velovpn.helper"
    public nonisolated static let helperPlistPath = "/Library/LaunchDaemons/com.local.velovpn.helper.plist"
    public nonisolated static let helperLabel = "com.local.velovpn.helper"
    public nonisolated static let legacyHelperLabel = "com.local.univpn.helper"
    public nonisolated static let legacyHelperInstallPath = "/Library/PrivilegedHelperTools/com.local.univpn.helper"
    public nonisolated static let legacyHelperPlistPath = "/Library/LaunchDaemons/com.local.univpn.helper.plist"

    @Published public var state: ConnectionState = .disconnected
    @Published public var assignedVIP: String = ""
    @Published public var interfaceName: String = ""
    @Published public var activeRoutes: [String] = []
    @Published public var certFingerprint: String = ""
    @Published public var protocolGeneration: String = ""
    @Published public var txBytes: UInt64 = 0
    @Published public var rxBytes: UInt64 = 0
    @Published public var txPackets: UInt64 = 0
    @Published public var rxPackets: UInt64 = 0
    @Published public var txSpeedBytesPerSec: Double = 0
    @Published public var rxSpeedBytesPerSec: Double = 0
    @Published public var connectedSeconds: Int = 0
    @Published public var logs: [LogEntry] = []
    @Published public var latestLogSummary: String = ""
    @Published public var isHelperInstalled: Bool = false
    @Published public var isInstallingHelper: Bool = false
    @Published public var helperVersion: String = ""

    private var listenFD: Int32 = -1
    private var clientFD: Int32 = -1
    private var socketPath: String = ""
    private var tempConfigPath: String = ""
    private var usingDaemonConnection = false
    private var awaitingDaemonConnectAck = false
    private var testProcess: Process?
    private var durationTimer: Timer?
    private var connectedAt: Date?
    private var lastStatsAt: Date?
    private var lastTxBytes: UInt64 = 0
    private var lastRxBytes: UInt64 = 0
    private let maxLogEntries = 500
    private let encoder = JSONEncoder()

    public init() {
        refreshHelperStatus()
    }

    public func appendLog(_ level: String, _ message: String, timestamp: Date = Date()) {
        logs.append(LogEntry(timestamp: timestamp, level: level, message: message))
        if logs.count > maxLogEntries {
            logs.removeFirst(logs.count - maxLogEntries)
        }
        latestLogSummary = message
    }

    public func clearLogs() {
        logs.removeAll()
        latestLogSummary = ""
    }

    public func copyAllLogs() {
        let text = logs.map { "[\($0.formattedTime)] [\($0.level)] \($0.message)" }.joined(separator: "\n")
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
    }

    public func copyText(_ text: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
    }

    // MARK: - LaunchDaemon Helper Management

    public func refreshHelperStatus() {
        DispatchQueue.global(qos: .utility).async { [weak self] in
            var status = Self.probeDaemonSocket(at: Self.helperSocketPath)
            if !status.alive {
                status = Self.probeDaemonSocket(at: Self.legacyHelperSocketPath)
            }
            DispatchQueue.main.async {
                self?.isHelperInstalled = status.alive
                self?.helperVersion = status.version
            }
        }
    }

    private nonisolated static func probeDaemonSocket(at path: String) -> (alive: Bool, version: String) {
        guard FileManager.default.fileExists(atPath: path) else {
            return (false, "")
        }
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return (false, "") }
        defer { Darwin.close(fd) }

        var tv = timeval(tv_sec: 1, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8)
        let maxLen = MemoryLayout.size(ofValue: addr.sun_path) - 1
        guard bytes.count <= maxLen else { return (false, "") }
        withUnsafeMutableBytes(of: &addr.sun_path) { ptr in
            for i in 0..<bytes.count { ptr[i] = bytes[i] }
        }
        let rc = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard rc == 0 else { return (false, "") }

        if var pingData = try? JSONEncoder().encode(IPCCommand.ping) {
            pingData.append(0x0A)
            pingData.withUnsafeBytes { raw in
                if let base = raw.baseAddress {
                    _ = Darwin.write(fd, base, raw.count)
                }
            }
        }

        var buf = [UInt8](repeating: 0, count: 1024)
        let n = Darwin.read(fd, &buf, buf.count)
        guard n > 0 else { return (true, "") }
        let chunk = Data(buf[0..<n])
        for line in chunk.split(separator: 0x0A) {
            if let ev = try? JSONDecoder().decode(IPCEvent.self, from: Data(line)),
               case .helperReady(let ver) = ev {
                return (true, ver)
            }
        }
        return (true, "")
    }

    public func installHelper(thenConnect profile: UniVPNProfile? = nil) {
        guard !isInstallingHelper else { return }
        guard let coreURL = locateCoreBinary() else {
            state = .failed("未找到核心引擎 velovpn-core")
            appendLog("ERROR", "未找到核心引擎 velovpn-core，无法安装免密后台服务")
            return
        }

        isInstallingHelper = true
        appendLog("INFO", "正在安装免密后台服务 (仅本次需要管理员密码)…")

        let plistContent = """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0">
        <dict>
            <key>Label</key>
            <string>\(Self.helperLabel)</string>
            <key>ProgramArguments</key>
            <array>
                <string>\(Self.helperInstallPath)</string>
                <string>--daemon</string>
                <string>\(Self.helperSocketPath)</string>
            </array>
            <key>RunAtLoad</key>
            <true/>
            <key>KeepAlive</key>
            <true/>
        </dict>
        </plist>
        """

        let tmpPlist = URL(fileURLWithPath: NSTemporaryDirectory())
            .appendingPathComponent("velovpn-helper-\(UUID().uuidString).plist")
        do {
            try plistContent.write(to: tmpPlist, atomically: true, encoding: .utf8)
        } catch {
            isInstallingHelper = false
            appendLog("ERROR", "生成 LaunchDaemon 配置失败: \(error.localizedDescription)")
            return
        }

        func shellQuote(_ s: String) -> String {
            "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
        }
        func escapeAS(_ s: String) -> String {
            s.replacingOccurrences(of: "\\", with: "\\\\")
                .replacingOccurrences(of: "\"", with: "\\\"")
        }

        let cmd = [
            "launchctl bootout system/\(Self.legacyHelperLabel) 2>/dev/null || true",
            "rm -f \(shellQuote(Self.legacyHelperPlistPath)) \(shellQuote(Self.legacyHelperInstallPath)) \(shellQuote(Self.legacyHelperSocketPath))",
            "mkdir -p /Library/PrivilegedHelperTools /Library/LaunchDaemons",
            "cp \(shellQuote(coreURL.path)) \(shellQuote(Self.helperInstallPath))",
            "chown root:wheel \(shellQuote(Self.helperInstallPath))",
            "chmod 755 \(shellQuote(Self.helperInstallPath))",
            "cp \(shellQuote(tmpPlist.path)) \(shellQuote(Self.helperPlistPath))",
            "chown root:wheel \(shellQuote(Self.helperPlistPath))",
            "chmod 644 \(shellQuote(Self.helperPlistPath))",
            "launchctl bootout system/\(Self.helperLabel) 2>/dev/null || true",
            "launchctl bootstrap system \(shellQuote(Self.helperPlistPath))"
        ].joined(separator: " && ")

        let script = "do shell script \"\(escapeAS(cmd))\" with administrator privileges"

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
            proc.arguments = ["-e", script]
            let errPipe = Pipe()
            proc.standardError = errPipe
            proc.standardOutput = Pipe()
            var installErr: String?
            do {
                try proc.run()
                proc.waitUntilExit()
                if proc.terminationStatus != 0 {
                    let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
                    installErr = String(data: errData, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? "授权已取消"
                }
            } catch {
                installErr = error.localizedDescription
            }
            unlink(tmpPlist.path)

            if let err = installErr {
                DispatchQueue.main.async {
                    self?.isInstallingHelper = false
                    self?.appendLog("ERROR", "安装免密后台服务失败: \(err)")
                }
                return
            }

            // Wait briefly for launchd to spawn daemon and open socket
            var ready = false
            var version = ""
            for _ in 0..<20 {
                let probe = Self.probeDaemonSocket(at: Self.helperSocketPath)
                if probe.alive {
                    ready = true
                    version = probe.version
                    break
                }
                Thread.sleep(forTimeInterval: 0.15)
            }

            DispatchQueue.main.async {
                guard let self = self else { return }
                self.isInstallingHelper = false
                self.isHelperInstalled = ready
                self.helperVersion = version
                if ready {
                    self.appendLog("INFO", "免密后台服务安装成功 (v\(version.isEmpty ? "1.2.0" : version))，后续连接无需再输入管理员密码")
                    if let profile = profile {
                        self.connect(profile: profile, allowOneTimePrompt: false)
                    }
                } else {
                    self.appendLog("WARN", "服务已写入，但暂未检测到守护进程套接字，请稍候重试")
                }
            }
        }
    }

    public func uninstallHelper() {
        if state.isActive {
            disconnect()
        }
        isInstallingHelper = true
        appendLog("INFO", "正在卸载免密后台服务…")

        let cmd = "launchctl bootout system/\(Self.helperLabel) 2>/dev/null || true; launchctl bootout system/\(Self.legacyHelperLabel) 2>/dev/null || true; rm -f '\(Self.helperPlistPath)' '\(Self.helperInstallPath)' '\(Self.helperSocketPath)' '\(Self.legacyHelperPlistPath)' '\(Self.legacyHelperInstallPath)' '\(Self.legacyHelperSocketPath)'"
        let script = "do shell script \"\(cmd)\" with administrator privileges"

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
            proc.arguments = ["-e", script]
            let errPipe = Pipe()
            proc.standardError = errPipe
            proc.standardOutput = Pipe()
            var uninstallErr: String?
            do {
                try proc.run()
                proc.waitUntilExit()
                if proc.terminationStatus != 0 {
                    let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
                    uninstallErr = String(data: errData, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines)
                }
            } catch {
                uninstallErr = error.localizedDescription
            }

            DispatchQueue.main.async {
                guard let self = self else { return }
                self.isInstallingHelper = false
                if let err = uninstallErr, !err.isEmpty {
                    self.appendLog("ERROR", "卸载后台服务失败: \(err)")
                } else {
                    self.isHelperInstalled = false
                    self.helperVersion = ""
                    self.appendLog("INFO", "已卸载免密后台服务")
                }
            }
        }
    }

    // MARK: - Connection Lifecycle

    public struct ConfigValidationError: Error {
        public let message: String
        public init(_ message: String) { self.message = message }
    }

    public func buildConfig(from profile: UniVPNProfile) -> Result<UniVPNConfig, ConfigValidationError> {
        let host = profile.host.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !host.isEmpty else {
            return .failure(ConfigValidationError("请输入远程网关地址"))
        }
        guard let portNum = UInt16(profile.port.trimmingCharacters(in: .whitespacesAndNewlines)), portNum > 0 else {
            return .failure(ConfigValidationError("请输入有效的端口号 (1-65535)"))
        }
        let username = profile.username.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !username.isEmpty else {
            return .failure(ConfigValidationError("请输入登录账号"))
        }
        guard !profile.password.isEmpty else {
            return .failure(ConfigValidationError("请输入登录密码"))
        }

        let routes = profile.splitRoutesText
            .components(separatedBy: CharacterSet.newlines)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }

        return .success(UniVPNConfig(
            host: host,
            port: portNum,
            username: username,
            password: profile.password,
            domain: profile.domain.trimmingCharacters(in: .whitespacesAndNewlines),
            allowInsecureTLS: profile.allowInsecureTLS,
            allowLegacyTLS: profile.allowLegacyTLS,
            splitRoutes: routes,
            useGatewayRoutes: profile.useGatewayRoutes,
            useDataZeroPrefix: profile.useDataZeroPrefix,
            verboseProtocolLogs: profile.verboseProtocolLogs,
            testOnly: profile.testOnly
        ))
    }

    public func connect(profile: UniVPNProfile, allowOneTimePrompt: Bool = true) {
        guard !state.isActive else { return }

        let config: UniVPNConfig
        switch buildConfig(from: profile) {
        case .success(let cfg):
            config = cfg
        case .failure(let err):
            state = .failed(err.message)
            appendLog("ERROR", err.message)
            return
        }

        resetMetrics()
        state = .connecting

        // 1. Handshake diagnostic mode: unprivileged direct child process
        if config.testOnly {
            guard let coreURL = locateCoreBinary() else {
                state = .failed("未找到核心引擎 velovpn-core")
                appendLog("ERROR", "未找到核心引擎可执行文件 velovpn-core")
                return
            }
            appendLog("INFO", "启动仅握手诊断模式（免管理员权限）")
            do {
                let sockPath = "/tmp/velovpn-ui-\(UUID().uuidString.prefix(8)).sock"
                try setupListeningSocket(at: sockPath)
                let cfgURL = URL(fileURLWithPath: NSTemporaryDirectory())
                    .appendingPathComponent("velovpn-cfg-\(UUID().uuidString).json")
                let cfgData = try encoder.encode(config)
                try cfgData.write(to: cfgURL, options: [.atomic])
                chmod(cfgURL.path, 0o600)
                self.tempConfigPath = cfgURL.path
                try launchDirectCore(coreURL: coreURL, configPath: cfgURL.path, socketPath: sockPath)
            } catch {
                cleanupResources()
                state = .failed(error.localizedDescription)
                appendLog("ERROR", error.localizedDescription)
            }
            return
        }

        // 2. Preferred path: connect through persistent root LaunchDaemon (zero password prompts!)
        if connectViaDaemonIfAvailable(config: config) {
            return
        }

        // 3. Fallback: one-time osascript prompt
        guard allowOneTimePrompt else {
            state = .failed("免密后台服务未就绪")
            return
        }

        guard let coreURL = locateCoreBinary() else {
            state = .failed("未找到核心引擎 velovpn-core")
            appendLog("ERROR", "未找到核心引擎可执行文件 velovpn-core")
            return
        }

        appendLog("INFO", "启动核心引擎: \(coreURL.lastPathComponent) (完整 VPN 隧道)")
        do {
            let sockPath = "/tmp/velovpn-ui-\(UUID().uuidString.prefix(8)).sock"
            try setupListeningSocket(at: sockPath)

            let cfgURL = URL(fileURLWithPath: NSTemporaryDirectory())
                .appendingPathComponent("velovpn-cfg-\(UUID().uuidString).json")
            let cfgData = try encoder.encode(config)
            try cfgData.write(to: cfgURL, options: [.atomic])
            chmod(cfgURL.path, 0o600)
            self.tempConfigPath = cfgURL.path

            appendLog("INFO", "正在请求管理员权限以创建 utun 网卡并配置路由…")
            try launchPrivilegedCore(coreURL: coreURL, configPath: cfgURL.path, socketPath: sockPath)
        } catch {
            cleanupResources()
            state = .failed(error.localizedDescription)
            appendLog("ERROR", error.localizedDescription)
        }
    }

    private func connectViaDaemonIfAvailable(config: UniVPNConfig) -> Bool {
        let candidates = [Self.helperSocketPath, Self.legacyHelperSocketPath]
        guard let path = candidates.first(where: { FileManager.default.fileExists(atPath: $0) }) else {
            isHelperInstalled = false
            return false
        }

        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8)
        let maxLen = MemoryLayout.size(ofValue: addr.sun_path) - 1
        guard bytes.count <= maxLen else {
            Darwin.close(fd)
            return false
        }
        withUnsafeMutableBytes(of: &addr.sun_path) { ptr in
            for i in 0..<bytes.count { ptr[i] = bytes[i] }
        }
        let rc = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard rc == 0 else {
            Darwin.close(fd)
            isHelperInstalled = false
            return false
        }

        self.clientFD = fd
        self.usingDaemonConnection = true
        self.awaitingDaemonConnectAck = true
        self.isHelperInstalled = true
        appendLog("INFO", "已通过免密后台服务发起连接…")

        if var data = try? encoder.encode(IPCCommand.connect(config)) {
            data.append(0x0A)
            data.withUnsafeBytes { rawBuf in
                guard let base = rawBuf.baseAddress else { return }
                var sent = 0
                while sent < rawBuf.count {
                    let n = Darwin.write(fd, base.advanced(by: sent), rawBuf.count - sent)
                    if n <= 0 {
                        if errno == EINTR { continue }
                        break
                    }
                    sent += n
                }
            }
        }

        startReadingFromClientFD(fd)
        return true
    }

    public func disconnect() {
        guard state.isActive || clientFD >= 0 || listenFD >= 0 || testProcess != nil else { return }
        state = .disconnecting
        appendLog("INFO", "正在发送断开指令…")

        if clientFD >= 0 {
            if var data = try? encoder.encode(IPCCommand.disconnect) {
                data.append(0x0A)
                data.withUnsafeBytes { rawBuf in
                    guard let base = rawBuf.baseAddress else { return }
                    _ = Darwin.write(clientFD, base, rawBuf.count)
                }
            }
        }

        DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { [weak self] in
            guard let self = self else { return }
            if case .disconnecting = self.state {
                self.cleanupResources()
                self.stopDurationTimer()
                self.state = .disconnected
            }
        }
    }

    public func disconnectImmediatelyForTermination() {
        if clientFD >= 0 {
            if var data = try? encoder.encode(IPCCommand.disconnect) {
                data.append(0x0A)
                data.withUnsafeBytes { rawBuf in
                    guard let base = rawBuf.baseAddress else { return }
                    _ = Darwin.write(clientFD, base, rawBuf.count)
                }
            }
        }
        testProcess?.terminate()
        cleanupResources()
    }

    private func locateCoreBinary() -> URL? {
        let fm = FileManager.default
        if let appDir = Bundle.main.executableURL?.deletingLastPathComponent() {
            let bundled = appDir.appendingPathComponent("velovpn-core")
            if fm.isExecutableFile(atPath: bundled.path) {
                return bundled
            }
        }
        let cwd = URL(fileURLWithPath: fm.currentDirectoryPath)
        for rel in [".build/release/velovpn-core", ".build/debug/velovpn-core"] {
            let candidate = cwd.appendingPathComponent(rel)
            if fm.isExecutableFile(atPath: candidate.path) {
                return candidate
            }
        }
        return nil
    }

    private func setupListeningSocket(at path: String) throws {
        cleanupSocketOnly()
        unlink(path)

        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw NSError(domain: "TunnelManager", code: Int(errno), userInfo: [
                NSLocalizedDescriptionKey: "创建控制套接字失败: \(String(cString: strerror(errno)))"
            ])
        }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(path.utf8)
        withUnsafeMutableBytes(of: &addr.sun_path) { ptr in
            for i in 0..<min(pathBytes.count, ptr.count - 1) {
                ptr[i] = pathBytes[i]
            }
        }

        let bindRes = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard bindRes == 0 else {
            let err = errno
            Darwin.close(fd)
            throw NSError(domain: "TunnelManager", code: Int(err), userInfo: [
                NSLocalizedDescriptionKey: "绑定控制套接字失败: \(String(cString: strerror(err)))"
            ])
        }

        chmod(path, 0o600)

        guard Darwin.listen(fd, 1) == 0 else {
            let err = errno
            Darwin.close(fd)
            unlink(path)
            throw NSError(domain: "TunnelManager", code: Int(err), userInfo: [
                NSLocalizedDescriptionKey: "监听控制套接字失败: \(String(cString: strerror(err)))"
            ])
        }

        self.listenFD = fd
        self.socketPath = path
        self.usingDaemonConnection = false

        DispatchQueue.global(qos: .utility).async { [weak self] in
            var clientAddr = sockaddr()
            var clientLen = socklen_t(MemoryLayout<sockaddr>.size)
            let accepted = Darwin.accept(fd, &clientAddr, &clientLen)
            guard accepted >= 0 else { return }

            DispatchQueue.main.async {
                guard let self = self else {
                    Darwin.close(accepted)
                    return
                }
                self.clientFD = accepted
            }

            self?.readLoop(fd: accepted)
        }
    }

    private func startReadingFromClientFD(_ fd: Int32) {
        DispatchQueue.global(qos: .utility).async { [weak self] in
            self?.readLoop(fd: fd)
        }
    }

    private nonisolated func readLoop(fd: Int32) {
        var buffer = [UInt8](repeating: 0, count: 4096)
        var pending = Data()
        while true {
            let n = Darwin.read(fd, &buffer, buffer.count)
            if n <= 0 {
                if n < 0 && errno == EINTR { continue }
                break
            }
            pending.append(contentsOf: buffer[0..<n])
            while let nl = pending.firstIndex(of: 0x0A) {
                let line = pending.subdata(in: pending.startIndex..<nl)
                pending.removeSubrange(pending.startIndex...nl)
                if let event = try? JSONDecoder().decode(IPCEvent.self, from: line) {
                    DispatchQueue.main.async { [weak self] in
                        self?.handleEvent(event)
                    }
                }
            }
        }

        Darwin.close(fd)
        DispatchQueue.main.async { [weak self] in
            guard let self = self else { return }
            if self.clientFD == fd {
                self.clientFD = -1
            }
            if self.state.isActive || self.state == .disconnecting {
                self.stopDurationTimer()
                if case .failed = self.state {
                    // preserve failure message
                } else {
                    self.state = .disconnected
                }
            }
            self.cleanupResources()
        }
    }

    private func launchDirectCore(coreURL: URL, configPath: String, socketPath: String) throws {
        let proc = Process()
        proc.executableURL = coreURL
        proc.arguments = ["--config", configPath, "--delete-config", "--socket", socketPath]
        let stderrPipe = Pipe()
        proc.standardError = stderrPipe
        proc.standardOutput = Pipe()
        proc.terminationHandler = { [weak self] p in
            let errData = stderrPipe.fileHandleForReading.readDataToEndOfFile()
            let errText = String(data: errData, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            DispatchQueue.main.async {
                guard let self = self else { return }
                self.testProcess = nil
                if !errText.isEmpty {
                    self.appendLog("ERROR", errText)
                }
                if p.terminationStatus != 0 && self.state.isActive {
                    self.state = .failed("核心引擎异常退出 (code \(p.terminationStatus))")
                    self.stopDurationTimer()
                }
            }
        }
        try proc.run()
        self.testProcess = proc
    }

    private func launchPrivilegedCore(coreURL: URL, configPath: String, socketPath: String) throws {
        func shellQuote(_ s: String) -> String {
            "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
        }
        func appleScriptStringEscape(_ s: String) -> String {
            s.replacingOccurrences(of: "\\", with: "\\\\")
                .replacingOccurrences(of: "\"", with: "\\\"")
        }

        let shellCmd = "\(shellQuote(coreURL.path)) --config \(shellQuote(configPath)) --delete-config --socket \(shellQuote(socketPath)) >/dev/null 2>&1 &"
        let scriptSource = "do shell script \"\(appleScriptStringEscape(shellCmd))\" with administrator privileges"

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
            proc.arguments = ["-e", scriptSource]
            let errPipe = Pipe()
            proc.standardError = errPipe
            proc.standardOutput = Pipe()
            do {
                try proc.run()
                proc.waitUntilExit()
                if proc.terminationStatus != 0 {
                    let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
                    let errStr = String(data: errData, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? "管理员授权取消或失败"
                    DispatchQueue.main.async {
                        guard let self = self else { return }
                        self.cleanupResources()
                        self.state = .failed("未能获取管理员权限: \(errStr)")
                        self.appendLog("ERROR", "未能获取管理员权限: \(errStr)")
                    }
                }
            } catch {
                DispatchQueue.main.async {
                    guard let self = self else { return }
                    self.cleanupResources()
                    self.state = .failed("调用权限授权失败: \(error.localizedDescription)")
                    self.appendLog("ERROR", "调用权限授权失败: \(error.localizedDescription)")
                }
            }
        }
    }

    private func handleEvent(_ event: IPCEvent) {
        switch event {
        case .helperReady(let version):
            self.isHelperInstalled = true
            self.helperVersion = version
        case .state(let newState):
            if usingDaemonConnection && awaitingDaemonConnectAck {
                if case .disconnected = newState {
                    // Ignore stale initial .disconnected emitted by v1.1.0 daemon on accept()
                    return
                }
                awaitingDaemonConnectAck = false
            }
            self.state = newState
            switch newState {
            case .connected:
                self.startDurationTimer()
            case .disconnected:
                self.stopDurationTimer()
                if usingDaemonConnection {
                    cleanupSocketOnly()
                }
            case .failed:
                self.stopDurationTimer()
                if usingDaemonConnection {
                    cleanupSocketOnly()
                }
            default:
                break
            }
        case .sessionInfo(let vip, let ifname, let routes, let fingerprint, let protoGen):
            self.assignedVIP = vip
            self.interfaceName = ifname ?? "仅诊断模式"
            self.activeRoutes = routes
            self.certFingerprint = fingerprint
            self.protocolGeneration = protoGen ?? ""
        case .stats(let txb, let rxb, let txp, let rxp):
            let now = Date()
            if let last = lastStatsAt {
                let dt = max(now.timeIntervalSince(last), 0.1)
                txSpeedBytesPerSec = Double(txb >= lastTxBytes ? txb - lastTxBytes : 0) / dt
                rxSpeedBytesPerSec = Double(rxb >= lastRxBytes ? rxb - lastRxBytes : 0) / dt
            }
            lastStatsAt = now
            lastTxBytes = txb
            lastRxBytes = rxb
            txBytes = txb
            rxBytes = rxb
            txPackets = txp
            rxPackets = rxp
        case .log(let level, let message, let ts):
            appendLog(level, message, timestamp: Date(timeIntervalSince1970: ts))
        }
    }

    private func startDurationTimer() {
        stopDurationTimer()
        connectedAt = Date()
        connectedSeconds = 0
        durationTimer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] _ in
            Task { @MainActor [weak self] in
                guard let self = self, let start = self.connectedAt else { return }
                self.connectedSeconds = Int(Date().timeIntervalSince(start))
            }
        }
    }

    private func stopDurationTimer() {
        durationTimer?.invalidate()
        durationTimer = nil
        connectedAt = nil
    }

    private func resetMetrics() {
        assignedVIP = ""
        interfaceName = ""
        activeRoutes = []
        certFingerprint = ""
        protocolGeneration = ""
        txBytes = 0
        rxBytes = 0
        txPackets = 0
        rxPackets = 0
        txSpeedBytesPerSec = 0
        rxSpeedBytesPerSec = 0
        connectedSeconds = 0
        lastStatsAt = nil
        lastTxBytes = 0
        lastRxBytes = 0
    }

    private func cleanupSocketOnly() {
        if clientFD >= 0 {
            Darwin.close(clientFD)
            clientFD = -1
        }
        if listenFD >= 0 {
            Darwin.close(listenFD)
            listenFD = -1
        }
        if !socketPath.isEmpty {
            unlink(socketPath)
            socketPath = ""
        }
        usingDaemonConnection = false
        awaitingDaemonConnectAck = false
    }

    private func cleanupResources() {
        cleanupSocketOnly()
        if !tempConfigPath.isEmpty {
            unlink(tempConfigPath)
            tempConfigPath = ""
        }
    }

    public static func formatBytes(_ bytes: UInt64) -> String {
        let b = Double(bytes)
        if b < 1024 { return "\(bytes) B" }
        if b < 1024 * 1024 { return String(format: "%.1f KB", b / 1024) }
        if b < 1024 * 1024 * 1024 { return String(format: "%.2f MB", b / (1024 * 1024)) }
        return String(format: "%.2f GB", b / (1024 * 1024 * 1024))
    }

    public static func formatDuration(_ seconds: Int) -> String {
        let h = seconds / 3600
        let m = (seconds % 3600) / 60
        let s = seconds % 60
        if h > 0 {
            return String(format: "%02d:%02d:%02d", h, m, s)
        }
        return String(format: "%02d:%02d", m, s)
    }
}
