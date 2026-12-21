import Foundation
import Darwin
import VeloVPNProtocol

private let helperVersion = "1.2.1"

private func printHelp() {
    let text = """
    velovpn-core \(helperVersion) - VeloVPN 核心协议引擎（兼容联软 UniVPN / 华为 SVN SSL VPN）

    用法:
      velovpn-core --daemon <unix-socket-path>
      velovpn-core --config <path> [--delete-config] [--socket <unix-socket-path>]
      velovpn-core --version
      velovpn-core --help

    选项:
      --daemon <path>    以常驻守护进程模式运行，监听指定 Unix Domain Socket 接收连接指令
      --config <path>    JSON 格式的 UniVPNConfig 配置文件路径（单次运行模式）
      --delete-config    读取配置后立即删除配置文件（避免凭据残留）
      --socket <path>    连接到 GUI 控制端的 Unix Domain Socket 路径
      --version          显示版本号
      --help             显示本帮助信息
    """
    print(text)
}

// MARK: - Helper to write newline-delimited IPCEvent JSON to a raw fd

private final class RawIPCSender {
    private let lock = NSLock()
    private var fd: Int32
    private let encoder = JSONEncoder()

    init(fd: Int32) {
        self.fd = fd
    }

    func setFD(_ newFD: Int32) {
        lock.lock()
        fd = newFD
        lock.unlock()
    }

    func send(_ event: IPCEvent) {
        guard var data = try? encoder.encode(event) else { return }
        data.append(0x0A)
        lock.lock()
        let currentFD = fd
        if currentFD >= 0 {
            data.withUnsafeBytes { rawBuf in
                guard let base = rawBuf.baseAddress else { return }
                var sent = 0
                while sent < rawBuf.count {
                    let n = Darwin.write(currentFD, base.advanced(by: sent), rawBuf.count - sent)
                    if n <= 0 {
                        if errno == EINTR { continue }
                        break
                    }
                    sent += n
                }
            }
        }
        lock.unlock()
    }
}

// MARK: - Persistent Daemon Mode

private final class ActiveTunnelSession {
    let engine: UniVPNClientEngine
    let utun: UtunDevice
    private let lock = NSLock()
    private var stopped = false
    private let sender: RawIPCSender

    init(config: UniVPNConfig, sender: RawIPCSender) {
        self.engine = UniVPNClientEngine(config: config)
        self.utun = UtunDevice()
        self.sender = sender
    }

    private func emitLog(_ level: String, _ message: String) {
        sender.send(.log(level: level, message: message, timestamp: Date().timeIntervalSince1970))
    }

    func start() {
        engine.onLog = { [weak self] lvl, msg in self?.emitLog(lvl, msg) }
        engine.onState = { [weak self] st in self?.sender.send(.state(st)) }
        engine.onStats = { [weak self] txb, rxb, txp, rxp in
            self?.sender.send(.stats(txBytes: txb, rxBytes: rxb, txPackets: txp, rxPackets: rxp))
        }

        let config = engine.config
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self = self else { return }
            var engineFailedEmitted = false
            do {
                var openedIfname: String?
                if !config.testOnly {
                    openedIfname = try self.utun.open()
                    self.emitLog("INFO", "已打开虚拟网卡接口: \(openedIfname ?? "")")
                } else {
                    self.emitLog("INFO", "运行模式: 仅握手诊断 (不创建 utun 网卡，不修改系统路由)")
                }

                var sessionDetails: SessionDetails?
                self.engine.onSessionInfo = { details in
                    sessionDetails = details
                }

                self.engine.onState = { [weak self] st in
                    if case .failed = st {
                        engineFailedEmitted = true
                    }
                    self?.sender.send(.state(st))
                }

                try self.engine.connect(timeout: 15, beforeConnect: { [weak self] resolvedIP in
                    guard let self = self, !config.testOnly else { return }
                    self.utun.pinGatewayBypassRoute(gatewayIP: resolvedIP) { [weak self] lvl, msg in
                        self?.emitLog(lvl, msg)
                    }
                })

                let sessionVIP = sessionDetails?.vip ?? self.engine.currentVIP()
                let sessionFingerprint = sessionDetails?.serverCertFingerprint ?? self.engine.currentCertFingerprint()
                let gatewayRoutes = sessionDetails?.gatewayRoutes ?? []
                let gatewayDNS = sessionDetails?.gatewayDNS ?? []
                let resolvedGWIP = sessionDetails?.resolvedGatewayIP ?? self.engine.currentResolvedGatewayIP()
                let protoGen = sessionDetails?.protocolGeneration

                if !config.testOnly {
                    var mergedRoutes: [String] = []
                    if config.useGatewayRoutes {
                        mergedRoutes.append(contentsOf: gatewayRoutes)
                    }
                    mergedRoutes.append(contentsOf: config.splitRoutes)

                    var dnsDomains: [String] = []
                    if let d = DNSResolver.extractBaseDomain(from: config.host) {
                        dnsDomains.append(d)
                    }
                    if let d = DNSResolver.extractBaseDomain(from: config.domain), !dnsDomains.contains(d) {
                        dnsDomains.append(d)
                    }

                    let configuredRoutes = try self.utun.configure(
                        vip: sessionVIP,
                        mtu: 1300,
                        routes: mergedRoutes,
                        gatewayIP: resolvedGWIP,
                        dnsServers: gatewayDNS,
                        dnsDomains: dnsDomains,
                        log: { [weak self] lvl, msg in self?.emitLog(lvl, msg) }
                    )
                    self.sender.send(.sessionInfo(
                        vip: sessionVIP,
                        interfaceName: openedIfname,
                        routes: configuredRoutes,
                        serverCertFingerprint: sessionFingerprint,
                        protocolGeneration: protoGen
                    ))

                    self.engine.onInboundIPv4 = { [weak self] ipv4 in
                        self?.utun.writeIPv4Packet(ipv4)
                    }

                    DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                        guard let self = self else { return }
                        while self.engine.isConnected() {
                            guard let pkt = self.utun.readIPv4Packet() else { break }
                            do {
                                try self.engine.sendOutboundIPv4(pkt)
                            } catch {
                                self.emitLog("WARN", "发送数据包失败: \(error.localizedDescription)")
                                self.stop(reason: "发送失败")
                                break
                            }
                        }
                    }
                } else {
                    self.sender.send(.sessionInfo(
                        vip: sessionVIP,
                        interfaceName: nil,
                        routes: [],
                        serverCertFingerprint: sessionFingerprint,
                        protocolGeneration: protoGen
                    ))
                }
            } catch {
                if self.engine.isConnected() {
                    self.engine.disconnect()
                }
                self.utun.teardown { [weak self] lvl, msg in self?.emitLog(lvl, msg) }
                if !engineFailedEmitted {
                    self.emitLog("ERROR", error.localizedDescription)
                    self.sender.send(.state(.failed(error.localizedDescription)))
                }
            }
        }
    }

    func stop(reason: String) {
        lock.lock()
        if stopped {
            lock.unlock()
            return
        }
        stopped = true
        lock.unlock()

        emitLog("INFO", "正在停止核心引擎 (\(reason)) …")
        sender.send(.state(.disconnecting))
        engine.disconnect()
        utun.teardown { [weak self] lvl, msg in self?.emitLog(lvl, msg) }
        sender.send(.state(.disconnected))
    }
}

private func runDaemon(socketPath: String) -> Never {
    signal(SIGPIPE, SIG_IGN)
    signal(SIGINT, SIG_IGN)
    signal(SIGTERM, SIG_IGN)

    unlink(socketPath)
    let listenFD = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
    guard listenFD >= 0 else {
        fputs("错误: 创建守护进程套接字失败: \(String(cString: strerror(errno)))\n", stderr)
        exit(1)
    }

    var addr = sockaddr_un()
    addr.sun_family = sa_family_t(AF_UNIX)
    let pathBytes = Array(socketPath.utf8)
    let maxLen = MemoryLayout.size(ofValue: addr.sun_path) - 1
    guard pathBytes.count <= maxLen else {
        Darwin.close(listenFD)
        fputs("错误: Unix Socket 路径过长\n", stderr)
        exit(1)
    }
    withUnsafeMutableBytes(of: &addr.sun_path) { ptr in
        for i in 0..<pathBytes.count {
            ptr[i] = pathBytes[i]
        }
    }

    let bindRes = withUnsafePointer(to: &addr) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            Darwin.bind(listenFD, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
        }
    }
    guard bindRes == 0 else {
        let err = errno
        Darwin.close(listenFD)
        fputs("错误: 绑定守护进程套接字失败: \(String(cString: strerror(err)))\n", stderr)
        exit(1)
    }

    // Grant access to local macOS `staff` group (gid 20) when running as root; falls back cleanly for non-root tests
    if geteuid() == 0, let grp = getgrnam("staff") {
        chown(socketPath, 0, grp.pointee.gr_gid)
    }
    chmod(socketPath, 0o660)

    guard Darwin.listen(listenFD, 4) == 0 else {
        let err = errno
        Darwin.close(listenFD)
        unlink(socketPath)
        fputs("错误: 监听守护进程套接字失败: \(String(cString: strerror(err)))\n", stderr)
        exit(1)
    }

    let sessionLock = NSLock()
    var activeSession: ActiveTunnelSession?
    var daemonStopping = false

    func stopDaemon() -> Never {
        sessionLock.lock()
        if daemonStopping {
            sessionLock.unlock()
            exit(0)
        }
        daemonStopping = true
        let s = activeSession
        activeSession = nil
        sessionLock.unlock()

        s?.stop(reason: "守护进程退出")
        Darwin.close(listenFD)
        unlink(socketPath)
        exit(0)
    }

    let sigintSrc = DispatchSource.makeSignalSource(signal: SIGINT, queue: .global())
    sigintSrc.setEventHandler { stopDaemon() }
    sigintSrc.resume()

    let sigtermSrc = DispatchSource.makeSignalSource(signal: SIGTERM, queue: .global())
    sigtermSrc.setEventHandler { stopDaemon() }
    sigtermSrc.resume()

    let decoder = JSONDecoder()

    while true {
        var clientAddr = sockaddr()
        var clientLen = socklen_t(MemoryLayout<sockaddr>.size)
        let clientFD = Darwin.accept(listenFD, &clientAddr, &clientLen)
        if clientFD < 0 {
            if errno == EINTR { continue }
            break
        }

        let sender = RawIPCSender(fd: clientFD)
        sender.send(.helperReady(version: helperVersion))

        var buf = [UInt8](repeating: 0, count: 8192)
        var pending = Data()

        while true {
            let n = Darwin.read(clientFD, &buf, buf.count)
            if n <= 0 {
                if n < 0 && errno == EINTR { continue }
                break
            }
            pending.append(contentsOf: buf[0..<n])
            while let nl = pending.firstIndex(of: 0x0A) {
                let line = pending.subdata(in: pending.startIndex..<nl)
                pending.removeSubrange(pending.startIndex...nl)
                guard let cmd = try? decoder.decode(IPCCommand.self, from: line) else { continue }
                switch cmd.cmd {
                case "ping":
                    sender.send(.helperReady(version: helperVersion))
                    sessionLock.lock()
                    let running = activeSession?.engine.isConnected() ?? false
                    sessionLock.unlock()
                    sender.send(.state(running ? .connected : .disconnected))
                case "connect":
                    guard let cfg = cmd.config else {
                        sender.send(.state(.failed("缺少连接配置")))
                        continue
                    }
                    sessionLock.lock()
                    let prev = activeSession
                    activeSession = nil
                    sessionLock.unlock()
                    prev?.stop(reason: "重新发起连接")

                    let session = ActiveTunnelSession(config: cfg, sender: sender)
                    sessionLock.lock()
                    activeSession = session
                    sessionLock.unlock()
                    session.start()
                case "disconnect":
                    sessionLock.lock()
                    let prev = activeSession
                    activeSession = nil
                    sessionLock.unlock()
                    if let prev = prev {
                        prev.stop(reason: "收到断开指令")
                    } else {
                        sender.send(.state(.disconnected))
                    }
                default:
                    break
                }
            }
        }

        // Client disconnected — tear down any active session so routes never linger
        sessionLock.lock()
        let leftover = activeSession
        activeSession = nil
        sessionLock.unlock()
        if let leftover = leftover {
            leftover.stop(reason: "UI 连接已断开")
        }
        sender.setFD(-1)
        Darwin.close(clientFD)
    }

    stopDaemon()
}

// MARK: - CLI Argument Parsing

var daemonSocketPath: String?
var configPath: String?
var deleteConfig = false
var socketPath: String?

let args = Array(CommandLine.arguments.dropFirst())
var idx = 0
while idx < args.count {
    switch args[idx] {
    case "--help", "-h":
        printHelp()
        exit(0)
    case "--version", "-v":
        print(helperVersion)
        exit(0)
    case "--daemon":
        if idx + 1 < args.count {
            daemonSocketPath = args[idx + 1]
            idx += 1
        } else {
            fputs("错误: --daemon 需要指定 Unix Socket 路径\n", stderr)
            exit(2)
        }
    case "--config":
        if idx + 1 < args.count {
            configPath = args[idx + 1]
            idx += 1
        } else {
            fputs("错误: --config 需要指定文件路径\n", stderr)
            exit(2)
        }
    case "--delete-config":
        deleteConfig = true
    case "--socket":
        if idx + 1 < args.count {
            socketPath = args[idx + 1]
            idx += 1
        } else {
            fputs("错误: --socket 需要指定路径\n", stderr)
            exit(2)
        }
    default:
        fputs("错误: 未知参数 \(args[idx])\n", stderr)
        exit(2)
    }
    idx += 1
}

if let daemonSock = daemonSocketPath {
    runDaemon(socketPath: daemonSock)
}

// MARK: - Single-Shot Mode (--config)

guard let cfgPath = configPath else {
    fputs("错误: 缺少 --config 或 --daemon 参数\n", stderr)
    printHelp()
    exit(2)
}

let ipc = ControlSocket()
if let sockPath = socketPath {
    do {
        try ipc.connect(path: sockPath)
    } catch {
        fputs("错误: \(error.localizedDescription)\n", stderr)
        exit(1)
    }
}

func emitLog(_ level: String, _ message: String) {
    ipc.send(.log(level: level, message: message, timestamp: Date().timeIntervalSince1970))
}

let configData: Data
do {
    configData = try Data(contentsOf: URL(fileURLWithPath: cfgPath))
    if deleteConfig {
        unlink(cfgPath)
    }
} catch {
    emitLog("ERROR", "读取配置文件失败: \(error.localizedDescription)")
    ipc.send(.state(.failed("读取配置文件失败: \(error.localizedDescription)")))
    exit(1)
}

let config: UniVPNConfig
do {
    config = try JSONDecoder().decode(UniVPNConfig.self, from: configData)
} catch {
    emitLog("ERROR", "解析配置文件失败: \(error.localizedDescription)")
    ipc.send(.state(.failed("解析配置文件失败: \(error.localizedDescription)")))
    exit(1)
}

signal(SIGPIPE, SIG_IGN)
signal(SIGINT, SIG_IGN)
signal(SIGTERM, SIG_IGN)

let engine = UniVPNClientEngine(config: config)
let utun = UtunDevice()
let shutdownSem = DispatchSemaphore(value: 0)
let shutdownLock = NSLock()
var shuttingDown = false

func initiateShutdown(reason: String) {
    shutdownLock.lock()
    if shuttingDown {
        shutdownLock.unlock()
        return
    }
    shuttingDown = true
    shutdownLock.unlock()

    emitLog("INFO", "正在停止核心引擎 (\(reason)) …")
    ipc.send(.state(.disconnecting))
    engine.disconnect()
    utun.teardown { lvl, msg in emitLog(lvl, msg) }
    ipc.send(.state(.disconnected))
    shutdownSem.signal()
}

let sigintSource = DispatchSource.makeSignalSource(signal: SIGINT, queue: .global())
sigintSource.setEventHandler { initiateShutdown(reason: "SIGINT") }
sigintSource.resume()

let sigtermSource = DispatchSource.makeSignalSource(signal: SIGTERM, queue: .global())
sigtermSource.setEventHandler { initiateShutdown(reason: "SIGTERM") }
sigtermSource.resume()

ipc.onDisconnectCommand = {
    initiateShutdown(reason: "收到断开指令")
}

engine.onLog = { level, message in
    emitLog(level, message)
}

engine.onState = { state in
    ipc.send(.state(state))
    if case .disconnected = state {
        initiateShutdown(reason: "连接已关闭")
    }
}

engine.onStats = { txb, rxb, txp, rxp in
    ipc.send(.stats(txBytes: txb, rxBytes: rxb, txPackets: txp, rxPackets: rxp))
}

var exitCode: Int32 = 0

do {
    var openedIfname: String?
    if !config.testOnly {
        openedIfname = try utun.open()
        emitLog("INFO", "已打开虚拟网卡接口: \(openedIfname ?? "")")
    } else {
        emitLog("INFO", "运行模式: 仅握手诊断 (不创建 utun 网卡，不修改系统路由)")
    }

    var sessionDetails: SessionDetails?
    engine.onSessionInfo = { details in
        sessionDetails = details
    }

    try engine.connect(timeout: 15, beforeConnect: { resolvedIP in
        guard !config.testOnly else { return }
        utun.pinGatewayBypassRoute(gatewayIP: resolvedIP) { lvl, msg in
            emitLog(lvl, msg)
        }
    })

    let sessionVIP = sessionDetails?.vip ?? engine.currentVIP()
    let sessionFingerprint = sessionDetails?.serverCertFingerprint ?? engine.currentCertFingerprint()
    let gatewayRoutes = sessionDetails?.gatewayRoutes ?? []
    let gatewayDNS = sessionDetails?.gatewayDNS ?? []
    let resolvedGWIP = sessionDetails?.resolvedGatewayIP ?? engine.currentResolvedGatewayIP()
    let protoGen = sessionDetails?.protocolGeneration

    var configuredRoutes: [String] = []
    if !config.testOnly {
        var mergedRoutes: [String] = []
        if config.useGatewayRoutes {
            mergedRoutes.append(contentsOf: gatewayRoutes)
        }
        mergedRoutes.append(contentsOf: config.splitRoutes)

        var dnsDomains: [String] = []
        if let d = DNSResolver.extractBaseDomain(from: config.host) {
            dnsDomains.append(d)
        }
        if let d = DNSResolver.extractBaseDomain(from: config.domain), !dnsDomains.contains(d) {
            dnsDomains.append(d)
        }

        configuredRoutes = try utun.configure(
            vip: sessionVIP,
            mtu: 1300,
            routes: mergedRoutes,
            gatewayIP: resolvedGWIP,
            dnsServers: gatewayDNS,
            dnsDomains: dnsDomains,
            log: { lvl, msg in emitLog(lvl, msg) }
        )
        ipc.send(.sessionInfo(
            vip: sessionVIP,
            interfaceName: openedIfname,
            routes: configuredRoutes,
            serverCertFingerprint: sessionFingerprint,
            protocolGeneration: protoGen
        ))

        engine.onInboundIPv4 = { ipv4 in
            utun.writeIPv4Packet(ipv4)
        }

        DispatchQueue.global(qos: .userInitiated).async {
            while engine.isConnected() {
                guard let pkt = utun.readIPv4Packet() else {
                    break
                }
                do {
                    try engine.sendOutboundIPv4(pkt)
                } catch {
                    emitLog("WARN", "发送数据包失败: \(error.localizedDescription)")
                    initiateShutdown(reason: "发送失败")
                    break
                }
            }
        }
    } else {
        ipc.send(.sessionInfo(
            vip: sessionVIP,
            interfaceName: nil,
            routes: [],
            serverCertFingerprint: sessionFingerprint,
            protocolGeneration: protoGen
        ))
    }

    shutdownSem.wait()
} catch {
    utun.teardown { lvl, msg in emitLog(lvl, msg) }
    exitCode = 1
}

Thread.sleep(forTimeInterval: 0.1)
ipc.close()
exit(exitCode)
