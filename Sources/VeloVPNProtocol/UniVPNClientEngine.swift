import Foundation

public struct SessionDetails: Sendable {
    public let vip: String
    public let serverCertFingerprint: String
    public let resolvedGatewayIP: String?
    public let gatewayRoutes: [String]
    public let gatewayDNS: [String]
    public let protocolGeneration: String // "V1" or "Legacy"

    public init(
        vip: String,
        serverCertFingerprint: String,
        resolvedGatewayIP: String? = nil,
        gatewayRoutes: [String] = [],
        gatewayDNS: [String] = [],
        protocolGeneration: String = "V1"
    ) {
        self.vip = vip
        self.serverCertFingerprint = serverCertFingerprint
        self.resolvedGatewayIP = resolvedGatewayIP
        self.gatewayRoutes = gatewayRoutes
        self.gatewayDNS = gatewayDNS
        self.protocolGeneration = protocolGeneration
    }
}

public final class UniVPNClientEngine {
    public let config: UniVPNConfig

    public var onState: ((ConnectionState) -> Void)?
    public var onLog: ((String, String) -> Void)?
    public var onSessionInfo: ((SessionDetails) -> Void)?
    public var onInboundIPv4: ((Data) -> Void)?
    public var onStats: ((UInt64, UInt64, UInt64, UInt64) -> Void)? // (txB, rxB, txP, rxP)

    private let stateLock = NSLock()
    private var isLegacyMode = false
    private var legacyUID: UInt32 = 0
    private var controlStream: TLSStream?
    private var dataStream: TLSStream?
    private var sessionToken: Data?
    private var assignedVIP: String = ""
    private var serverCertFingerprint: String = ""
    private var resolvedGatewayIP: String?
    private var running = false
    private var disconnected = false
    private var startTime = Date()

    private var txBytes: UInt64 = 0
    private var rxBytes: UInt64 = 0
    private var txPackets: UInt64 = 0
    private var rxPackets: UInt64 = 0

    private let timerQueue = DispatchQueue(label: "com.univpn.engine.timers")
    private var controlKeepaliveTimer: DispatchSourceTimer?
    private var dataKeepaliveTimer: DispatchSourceTimer?
    private var statsTimer: DispatchSourceTimer?

    public init(config: UniVPNConfig) {
        self.config = config
    }

    public func currentVIP() -> String {
        stateLock.lock()
        defer { stateLock.unlock() }
        return assignedVIP
    }

    public func currentCertFingerprint() -> String {
        stateLock.lock()
        defer { stateLock.unlock() }
        return serverCertFingerprint
    }

    public func currentResolvedGatewayIP() -> String? {
        stateLock.lock()
        defer { stateLock.unlock() }
        return resolvedGatewayIP
    }

    public func isConnected() -> Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return running && !disconnected
    }

    private func emitLog(_ level: String, _ message: String) {
        onLog?(level, message)
    }

    private func emitState(_ state: ConnectionState) {
        onState?(state)
    }

    private var effectiveDomain: String {
        let d = config.domain.trimmingCharacters(in: .whitespacesAndNewlines)
        return d.isEmpty ? config.host.trimmingCharacters(in: .whitespacesAndNewlines) : d
    }

    /// Executes full handshake (auto-detects V1 vs Legacy Huawei SVN gateways).
    /// Throws on any failure after cleaning up streams.
    public func connect(timeout: TimeInterval = 15, beforeConnect: ((String?) -> Void)? = nil) throws {
        stateLock.lock()
        if running {
            stateLock.unlock()
            return
        }
        running = true
        disconnected = false
        startTime = Date()
        stateLock.unlock()

        do {
            // 0. Resolve host with automatic fallback DNS if corporate/system DNS is unreachable
            emitState(.connecting)
            let origHost = config.host.trimmingCharacters(in: .whitespacesAndNewlines)
            let resolved = DNSResolver.resolveHost(origHost, log: { [weak self] lvl, msg in
                self?.emitLog(lvl, msg)
            })
            let connectHost = resolved.connectHost
            let resolvedIPv4: String? = {
                var v4 = in_addr()
                return inet_pton(AF_INET, connectHost, &v4) == 1 ? connectHost : nil
            }()
            stateLock.lock()
            self.resolvedGatewayIP = resolvedIPv4
            stateLock.unlock()

            // Allow caller (e.g. velovpn-core) to pin the real gateway IP to the physical router
            // BEFORE opening TLS sockets so proxy TUN interfaces (e.g. Clash Verge) cannot break an established connection.
            beforeConnect?(resolvedIPv4)

            if connectHost != origHost {
                emitLog("INFO", "正在连接控制通道 \(origHost):\(config.port) (\(connectHost)) …")
            } else {
                emitLog("INFO", "正在连接控制通道 \(origHost):\(config.port) …")
            }

            // 1. Connect probe/control TLS stream
            let ctrl = try TLSStream(
                host: connectHost,
                port: config.port,
                serverName: origHost,
                allowInsecureTLS: config.allowInsecureTLS,
                allowLegacyTLS: config.allowLegacyTLS,
                expectedCertFingerprint: nil,
                label: "control"
            )
            try ctrl.connect(timeout: timeout)
            let fingerprint = ctrl.peerCertFingerprint
            stateLock.lock()
            self.controlStream = ctrl
            self.serverCertFingerprint = fingerprint
            stateLock.unlock()
            emitLog("INFO", "控制通道 TLS 握手成功，证书指纹 SHA256: \(fingerprint.isEmpty ? "未知" : fingerprint)")

            // 2. FirstConnect (340 bytes) — determines V1 vs Legacy generation
            let firstConnect = WireCodec.buildFirstConnect(domain: effectiveDomain)
            if config.verboseProtocolLogs {
                emitLog("DEBUG", "发送 FirstConnect (\(firstConnect.count) 字节)，认证域: \"\(effectiveDomain)\"")
            }
            try ctrl.send(firstConnect)
            let fcFrame = try ctrl.readFrame(timeout: timeout)

            switch fcFrame {
            case .v1(let cmd, let payload):
                guard cmd == WireCodec.cmdFirstConnectResp else {
                    throw WireCodecError.invalidCommand(expected: WireCodec.cmdFirstConnectResp, got: cmd)
                }
                try WireCodec.validateFirstConnectResponse(payload: payload)
                emitLog("INFO", "FirstConnect 握手成功 (V1 协议)")
                try connectV1(
                    control: ctrl,
                    connectHost: connectHost,
                    origHost: origHost,
                    resolvedIPv4: resolvedIPv4,
                    fingerprint: fingerprint,
                    timeout: timeout
                )

            case .legacy(let sessionID, let cmd, _):
                emitLog("INFO", "检测到 Legacy 华为 SVN 网关 (sessionID=0x\(String(format: "%08x", sessionID)), cmd=0x\(String(format: "%04x", cmd)))，切换为 Legacy 协议")
                ctrl.close()
                stateLock.lock()
                self.controlStream = nil
                self.isLegacyMode = true
                stateLock.unlock()
                try connectLegacy(
                    connectHost: connectHost,
                    origHost: origHost,
                    resolvedIPv4: resolvedIPv4,
                    fingerprint: fingerprint,
                    timeout: timeout
                )
            }
        } catch {
            cleanup(notifyDisconnected: false)
            emitLog("ERROR", error.localizedDescription)
            emitState(.failed(error.localizedDescription))
            throw error
        }
    }

    // MARK: - V1 Flow

    private func connectV1(
        control ctrl: TLSStream,
        connectHost: String,
        origHost: String,
        resolvedIPv4: String?,
        fingerprint: String,
        timeout: TimeInterval
    ) throws {
        // 3. AUTH (0x01)
        emitState(.authenticating)
        let clientMAC = WireCodec.deriveClientMAC(host: origHost, username: config.username)
        if config.verboseProtocolLogs {
            let macStr = String(data: clientMAC.dropLast(), encoding: .utf8) ?? ""
            emitLog("DEBUG", "发送 AUTH (0x01)，账号: \(config.username)，派生 MAC: \(macStr)")
        }
        let authReq = try WireCodec.buildAuthRequest(
            domain: effectiveDomain,
            username: config.username,
            password: config.password,
            clientMAC: clientMAC
        )
        try ctrl.send(authReq)
        let authFrame = try ctrl.readFrame(timeout: timeout)
        guard case .v1(let authCmd, let authPayload) = authFrame else {
            throw WireCodecError.unexpectedLegacyFrame(sessionID: 0, cmd: 0)
        }
        guard authCmd == WireCodec.cmdAuth else {
            throw WireCodecError.invalidCommand(expected: WireCodec.cmdAuth, got: authCmd)
        }
        let token = try WireCodec.parseAuthResponse(payload: authPayload)
        stateLock.lock()
        self.sessionToken = token
        stateLock.unlock()
        emitLog("INFO", "身份认证成功，已获取会话令牌 \(WireCodec.maskToken(token))")

        // 4. REQVIP (0x03)
        emitState(.requestingVIP)
        let reqVIP = try WireCodec.buildReqVIPRequest(token: token)
        if config.verboseProtocolLogs {
            emitLog("DEBUG", "发送 REQVIP (0x03)")
        }
        try ctrl.send(reqVIP)
        let vipFrame = try ctrl.readFrame(timeout: timeout)
        guard case .v1(let vipCmd, let vipPayload) = vipFrame else {
            throw WireCodecError.unexpectedLegacyFrame(sessionID: 0, cmd: 0)
        }
        guard vipCmd == WireCodec.cmdReqVIP else {
            throw WireCodecError.invalidCommand(expected: WireCodec.cmdReqVIP, got: vipCmd)
        }
        let assignment = try WireCodec.parseReqVIPResponse(payload: vipPayload)
        stateLock.lock()
        self.assignedVIP = assignment.ipv4
        stateLock.unlock()
        emitLog("INFO", "网关分配虚拟 IP: \(assignment.ipv4)")
        if config.verboseProtocolLogs && !assignment.extraTLVSummaries.isEmpty {
            emitLog("DEBUG", "REQVIP 附加字段: \(assignment.extraTLVSummaries.joined(separator: ", "))")
        }

        // 5. Open second TLS Data channel pinned to control peer cert
        emitState(.openingDataChannel)
        emitLog("INFO", "正在建立数据通道 (已绑定控制通道证书指纹) …")
        let data = try TLSStream(
            host: connectHost,
            port: config.port,
            serverName: origHost,
            allowInsecureTLS: config.allowInsecureTLS,
            allowLegacyTLS: config.allowLegacyTLS,
            expectedCertFingerprint: fingerprint.isEmpty ? nil : fingerprint,
            label: "data"
        )
        try data.connect(timeout: timeout)
        stateLock.lock()
        self.dataStream = data
        stateLock.unlock()

        let dataConnectReq = try WireCodec.buildDataConnectRequest(token: token)
        try data.send(dataConnectReq)
        let dcFrame = try data.readFrame(timeout: timeout)
        guard case .v1(let dcCmd, let dcPayload) = dcFrame else {
            throw WireCodecError.unexpectedLegacyFrame(sessionID: 0, cmd: 0)
        }
        guard dcCmd == WireCodec.cmdDataConnect else {
            throw WireCodecError.invalidCommand(expected: WireCodec.cmdDataConnect, got: dcCmd)
        }
        try WireCodec.validateDataConnectResponse(payload: dcPayload)
        emitLog("INFO", "数据通道 DATA_CONNECT 建立成功")

        onSessionInfo?(SessionDetails(
            vip: assignment.ipv4,
            serverCertFingerprint: fingerprint,
            resolvedGatewayIP: resolvedIPv4,
            gatewayRoutes: [],
            gatewayDNS: [],
            protocolGeneration: "V1"
        ))
        emitState(.connected)

        startV1BackgroundLoops(control: ctrl, data: data, token: token)
    }

    // MARK: - Legacy Flow

    private func connectLegacy(
        connectHost: String,
        origHost: String,
        resolvedIPv4: String?,
        fingerprint: String,
        timeout: TimeInterval
    ) throws {
        // 1. HTTPS GET /netextension/netextensionlogin.html
        emitState(.authenticating)
        let macRaw = WireCodec.deriveClientMAC(host: origHost, username: config.username)
        let macStr = (String(data: macRaw.dropLast(), encoding: .utf8) ?? "02-00-00-00-00-01")
            .replacingOccurrences(of: "-", with: "")
        let hostHeader = "\(origHost):\(config.port)"

        let authStream = try TLSStream(
            host: connectHost,
            port: config.port,
            serverName: origHost,
            allowInsecureTLS: config.allowInsecureTLS,
            allowLegacyTLS: config.allowLegacyTLS,
            expectedCertFingerprint: fingerprint.isEmpty ? nil : fingerprint,
            label: "legacy-auth"
        )
        defer { authStream.close() }
        try authStream.connect(timeout: timeout)

        if config.verboseProtocolLogs {
            emitLog("DEBUG", "发送 Legacy 登录请求: /netextension/netextensionlogin.html (账号: \(config.username))")
        }
        let httpReq = WireCodec.buildLegacyAuthHTTPRequest(
            hostHeader: hostHeader,
            username: config.username,
            password: config.password,
            macNoDash: macStr
        )
        try authStream.send(httpReq)
        let authResp = try authStream.readAllUntilClose(timeout: timeout)
        let uid = try WireCodec.parseLegacyAuthResponse(authResp)
        stateLock.lock()
        self.legacyUID = uid
        stateLock.unlock()
        emitLog("INFO", "Legacy 身份认证成功 (UserID: 0x\(String(format: "%04x", uid >> 16))…)")

        // 2. Open single Legacy tunnel TLS connection (pinned to probe cert)
        emitState(.requestingVIP)
        let tunnel = try TLSStream(
            host: connectHost,
            port: config.port,
            serverName: origHost,
            allowInsecureTLS: config.allowInsecureTLS,
            allowLegacyTLS: config.allowLegacyTLS,
            expectedCertFingerprint: fingerprint.isEmpty ? nil : fingerprint,
            label: "legacy-tunnel"
        )
        try tunnel.connect(timeout: timeout)
        stateLock.lock()
        self.controlStream = tunnel
        stateLock.unlock()

        // ACL (0x0006) with 4 zero bytes
        let aclReq = try WireCodec.encodeLegacyFrame(sessionID: uid, cmd: WireCodec.cmdLegacyACL, payload: Data([0, 0, 0, 0]))
        try tunnel.send(aclReq)
        _ = try waitLegacyFrame(on: tunnel, expectedCmd: WireCodec.cmdLegacyACL, timeout: timeout)
        if config.verboseProtocolLogs {
            emitLog("DEBUG", "Legacy ACL 协商完成")
        }

        // REQVIP (0x0003) with empty payload
        let reqVIP = try WireCodec.encodeLegacyFrame(sessionID: uid, cmd: WireCodec.cmdLegacyReqVIP, payload: Data())
        try tunnel.send(reqVIP)
        let vipPayload = try waitLegacyFrame(on: tunnel, expectedCmd: WireCodec.cmdLegacyReqVIP, timeout: timeout)
        let netCfg = try WireCodec.parseLegacyReqVIPResponse(vipPayload)

        stateLock.lock()
        self.assignedVIP = netCfg.vip
        stateLock.unlock()
        emitLog("INFO", "网关分配虚拟 IP: \(netCfg.vip) / \(netCfg.mask)，下发路由 \(netCfg.routes.count) 条，DNS: \(netCfg.dns.isEmpty ? "无" : netCfg.dns.joined(separator: ", "))")

        onSessionInfo?(SessionDetails(
            vip: netCfg.vip,
            serverCertFingerprint: fingerprint,
            resolvedGatewayIP: resolvedIPv4,
            gatewayRoutes: netCfg.routes,
            gatewayDNS: netCfg.dns,
            protocolGeneration: "Legacy"
        ))
        emitState(.connected)

        startLegacyBackgroundLoops(tunnel: tunnel, uid: uid)
    }

    private func waitLegacyFrame(on stream: TLSStream, expectedCmd: UInt16, timeout: TimeInterval) throws -> Data {
        let deadline = Date().addingTimeInterval(timeout)
        while true {
            let remaining = deadline.timeIntervalSinceNow
            if remaining <= 0 {
                throw TLSStreamError.connectTimeout
            }
            let frame = try stream.readFrame(timeout: remaining)
            guard case .legacy(_, let cmd, let payload) = frame else {
                continue
            }
            if cmd == expectedCmd {
                return payload
            }
            if cmd == WireCodec.cmdLegacyKickout {
                let hex = payload.prefix(32).map { String(format: "%02x", $0) }.joined(separator: " ")
                self.emitLog("WARN", "握手阶段收到网关踢下线 (0x0008, len=\(payload.count)\(hex.isEmpty ? "" : ", data=\(hex)"))")
                throw WireCodecError.kickedByGateway
            }
        }
    }

    // MARK: - Background Loops

    private func startV1BackgroundLoops(control: TLSStream, data: TLSStream, token: Data) {
        DispatchQueue.global(qos: .utility).async { [weak self] in
            while let self = self, self.isConnected() {
                do {
                    let frame = try control.readFrame()
                    if case .v1(let cmd, let payload) = frame, cmd == WireCodec.cmdV1Kickout {
                        let hex = payload.prefix(32).map { String(format: "%02x", $0) }.joined(separator: " ")
                        self.emitLog("WARN", "已被网关踢下线 (0x32, len=\(payload.count)\(hex.isEmpty ? "" : ", data=\(hex)"))")
                        self.disconnect()
                        break
                    }
                    if self.config.verboseProtocolLogs {
                        switch frame {
                        case .v1(let cmd, let payload):
                            self.emitLog("DEBUG", "控制通道收到 cmd=0x\(String(format: "%02x", cmd)), len=\(payload.count)")
                        case .legacy(_, let cmd, let payload):
                            self.emitLog("DEBUG", "控制通道收到 Legacy cmd=0x\(String(format: "%04x", cmd)), len=\(payload.count)")
                        }
                    }
                } catch {
                    if self.isConnected() {
                        self.emitLog("WARN", "控制通道断开: \(error.localizedDescription)")
                        self.disconnect()
                    }
                    break
                }
            }
        }

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            while let self = self, self.isConnected() {
                do {
                    let frame = try data.readFrame()
                    guard case .v1(let cmd, let payload) = frame else { continue }
                    switch cmd {
                    case WireCodec.cmdDataPacket:
                        if let ipv4 = WireCodec.extractIPv4Packet(fromDataPayload: payload) {
                            self.stateLock.lock()
                            self.rxBytes += UInt64(ipv4.count)
                            self.rxPackets += 1
                            self.stateLock.unlock()
                            self.onInboundIPv4?(ipv4)
                        } else if self.config.verboseProtocolLogs {
                            self.emitLog("DEBUG", "忽略非 IPv4 数据帧 (len=\(payload.count))")
                        }
                    case WireCodec.cmdDataKeepalive:
                        if self.config.verboseProtocolLogs {
                            self.emitLog("DEBUG", "收到数据通道心跳回应 (0x65)")
                        }
                    default:
                        if self.config.verboseProtocolLogs {
                            self.emitLog("DEBUG", "数据通道收到未知 cmd=0x\(String(format: "%02x", cmd)), len=\(payload.count)")
                        }
                    }
                } catch {
                    if self.isConnected() {
                        self.emitLog("WARN", "数据通道断开: \(error.localizedDescription)")
                        self.disconnect()
                    }
                    break
                }
            }
        }

        let ctrlTimer = DispatchSource.makeTimerSource(queue: timerQueue)
        ctrlTimer.schedule(deadline: .now() + 10, repeating: 10)
        ctrlTimer.setEventHandler { [weak self] in
            guard let self = self, self.isConnected() else { return }
            let elapsed = UInt32(max(0, Date().timeIntervalSince(self.startTime) * 1000))
            do {
                let ka = try WireCodec.buildControlKeepalive(token: token, elapsedMs: elapsed)
                try control.send(ka)
                if self.config.verboseProtocolLogs {
                    self.emitLog("DEBUG", "发送控制心跳 (0x06), elapsed=\(elapsed)ms")
                }
            } catch {
                if self.isConnected() {
                    self.emitLog("WARN", "发送控制心跳失败: \(error.localizedDescription)")
                    self.disconnect()
                }
            }
        }
        ctrlTimer.resume()
        controlKeepaliveTimer = ctrlTimer

        let dataTimer = DispatchSource.makeTimerSource(queue: timerQueue)
        dataTimer.schedule(deadline: .now() + 15, repeating: 15)
        dataTimer.setEventHandler { [weak self] in
            guard let self = self, self.isConnected() else { return }
            do {
                let ka = try WireCodec.buildDataKeepalive()
                try data.send(ka)
                if self.config.verboseProtocolLogs {
                    self.emitLog("DEBUG", "发送数据心跳 (0x65)")
                }
            } catch {
                if self.isConnected() {
                    self.emitLog("WARN", "发送数据心跳失败: \(error.localizedDescription)")
                    self.disconnect()
                }
            }
        }
        dataTimer.resume()
        dataKeepaliveTimer = dataTimer

        startStatsTimer()
    }

    private func startLegacyBackgroundLoops(tunnel: TLSStream, uid: UInt32) {
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            while let self = self, self.isConnected() {
                do {
                    let frame = try tunnel.readFrame()
                    guard case .legacy(_, let cmd, let payload) = frame else { continue }
                    switch cmd {
                    case WireCodec.cmdLegacyData:
                        if let ipv4 = WireCodec.extractLegacyIPv4Packet(from: payload) {
                            self.stateLock.lock()
                            self.rxBytes += UInt64(ipv4.count)
                            self.rxPackets += 1
                            self.stateLock.unlock()
                            self.onInboundIPv4?(ipv4)
                        } else if self.config.verboseProtocolLogs {
                            self.emitLog("DEBUG", "Legacy 忽略非 IPv4 数据帧 (len=\(payload.count))")
                        }
                    case WireCodec.cmdLegacyKeepalive:
                        if self.config.verboseProtocolLogs {
                            self.emitLog("DEBUG", "收到 Legacy 心跳回应 (0x0007)")
                        }
                    case WireCodec.cmdLegacyKickout:
                        let hex = payload.prefix(32).map { String(format: "%02x", $0) }.joined(separator: " ")
                        self.emitLog("WARN", "已被网关踢下线 (0x0008, len=\(payload.count)\(hex.isEmpty ? "" : ", data=\(hex)"))")
                        self.disconnect()
                        return
                    default:
                        if self.config.verboseProtocolLogs {
                            self.emitLog("DEBUG", "Legacy 收到 cmd=0x\(String(format: "%04x", cmd)), len=\(payload.count)")
                        }
                    }
                } catch {
                    if self.isConnected() {
                        self.emitLog("WARN", "Legacy 隧道断开: \(error.localizedDescription)")
                        self.disconnect()
                    }
                    break
                }
            }
        }

        let kaTimer = DispatchSource.makeTimerSource(queue: timerQueue)
        kaTimer.schedule(deadline: .now() + 10, repeating: 10)
        kaTimer.setEventHandler { [weak self] in
            guard let self = self, self.isConnected() else { return }
            do {
                let ka = try WireCodec.encodeLegacyFrame(sessionID: uid, cmd: WireCodec.cmdLegacyKeepalive, payload: Data())
                try tunnel.send(ka)
                if self.config.verboseProtocolLogs {
                    self.emitLog("DEBUG", "发送 Legacy 心跳 (0x0007)")
                }
            } catch {
                if self.isConnected() {
                    self.emitLog("WARN", "发送 Legacy 心跳失败: \(error.localizedDescription)")
                    self.disconnect()
                }
            }
        }
        kaTimer.resume()
        controlKeepaliveTimer = kaTimer

        startStatsTimer()
    }

    private func startStatsTimer() {
        let sTimer = DispatchSource.makeTimerSource(queue: timerQueue)
        sTimer.schedule(deadline: .now() + 1, repeating: 1)
        sTimer.setEventHandler { [weak self] in
            guard let self = self, self.isConnected() else { return }
            self.stateLock.lock()
            let txb = self.txBytes
            let rxb = self.rxBytes
            let txp = self.txPackets
            let rxp = self.rxPackets
            self.stateLock.unlock()
            self.onStats?(txb, rxb, txp, rxp)
        }
        sTimer.resume()
        statsTimer = sTimer
    }

    public func sendOutboundIPv4(_ ipv4: Data) throws {
        // Huawei SVN gateways drop packets <= 40 bytes (including bare TCP ACKs)
        let padded = PacketPadder.pad(ipv4)

        stateLock.lock()
        guard running && !disconnected else {
            stateLock.unlock()
            throw TLSStreamError.connectionClosed
        }
        let legacy = isLegacyMode
        let uid = legacyUID
        let stream = legacy ? controlStream : dataStream
        stateLock.unlock()

        guard let targetStream = stream else {
            throw TLSStreamError.connectionClosed
        }

        let frame: Data
        if legacy {
            frame = try WireCodec.encodeLegacyFrame(sessionID: uid, cmd: WireCodec.cmdLegacyData, payload: padded)
        } else {
            frame = try WireCodec.buildDataPacket(ipv4Packet: padded, useZeroPrefix: config.useDataZeroPrefix)
        }
        try targetStream.send(frame)

        stateLock.lock()
        txBytes += UInt64(ipv4.count)
        txPackets += 1
        stateLock.unlock()
    }

    public func disconnect() {
        cleanup(notifyDisconnected: true)
    }

    private func cleanup(notifyDisconnected: Bool) {
        stateLock.lock()
        if disconnected {
            stateLock.unlock()
            return
        }
        disconnected = true
        running = false
        let ctrl = controlStream
        let data = dataStream
        controlStream = nil
        dataStream = nil
        let cTimer = controlKeepaliveTimer
        let dTimer = dataKeepaliveTimer
        let sTimer = statsTimer
        controlKeepaliveTimer = nil
        dataKeepaliveTimer = nil
        statsTimer = nil
        stateLock.unlock()

        cTimer?.cancel()
        dTimer?.cancel()
        sTimer?.cancel()
        data?.close()
        ctrl?.close()

        if notifyDisconnected {
            emitLog("INFO", "已断开连接")
            emitState(.disconnected)
        }
    }
}
