import XCTest
@testable import VeloVPNProtocol

final class MockGatewayIntegrationTests: XCTestCase {
    private var serverProcess: Process?
    private var tempDir: URL!
    private var port: UInt16 = 0

    override func setUpWithError() throws {
        try super.setUpWithError()
        let dir = URL(fileURLWithPath: NSTemporaryDirectory())
            .appendingPathComponent("univpn-mock-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        self.tempDir = dir

        let certPath = dir.appendingPathComponent("server.crt").path
        let keyPath = dir.appendingPathComponent("server.key").path
        let scriptPath = dir.appendingPathComponent("mock_gw.py").path

        // Generate self-signed cert
        let openssl = Process()
        openssl.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
        openssl.arguments = [
            "req", "-x509", "-newkey", "rsa:2048",
            "-keyout", keyPath, "-out", certPath,
            "-days", "1", "-nodes", "-subj", "/CN=127.0.0.1"
        ]
        openssl.standardOutput = Pipe()
        openssl.standardError = Pipe()
        try openssl.run()
        openssl.waitUntilExit()
        XCTAssertEqual(openssl.terminationStatus, 0, "openssl failed to generate temp cert")

        let pythonScript = """
        import socket, ssl, struct, sys, threading

        V1_MAGIC = b'\\xc1\\x92\\xa4\\xd6'
        LEGACY_MAGIC = b'\\xfe\\xfc\\xef\\xbe'
        TOKEN = bytes(range(1, 33))

        def recv_exact(conn, n):
            buf = bytearray()
            while len(buf) < n:
                chunk = conn.recv(n - len(buf))
                if not chunk:
                    return None
                buf.extend(chunk)
            return bytes(buf)

        def send_v1(conn, cmd, payload=b''):
            hdr = V1_MAGIC + bytes([0x01, cmd]) + struct.pack('>H', len(payload))
            conn.sendall(hdr + payload)

        def parse_tlvs(data):
            out = {}
            i = 0
            while i < len(data):
                t, l = struct.unpack('>HH', data[i:i+4])
                i += 4
                out[t] = data[i:i+l]
                i += l
            return out

        def enc_tlv(t, v):
            return struct.pack('>HH', t, len(v)) + v

        def handle_client(conn):
            try:
                first4 = recv_exact(conn, 4)
                if not first4:
                    return
                if first4 == LEGACY_MAGIC:
                    rest = recv_exact(conn, 336)
                    if not rest:
                        return
                    # Respond FirstConnect OK (V1 cmd=0x00, 4 zero bytes)
                    send_v1(conn, 0x00, b'\\x00\\x00\\x00\\x00')
                    # Control loop
                    while True:
                        hdr = recv_exact(conn, 8)
                        if not hdr:
                            break
                        if hdr[:4] != V1_MAGIC:
                            break
                        ver, cmd, plen = struct.unpack('>BBH', hdr[4:8])
                        payload = recv_exact(conn, plen)
                        if payload is None:
                            break
                        if cmd == 0x01:
                            tlvs = parse_tlvs(payload[260:])
                            user = tlvs.get(1, b'').rstrip(b'\\x00')
                            pwd = tlvs.get(2, b'').rstrip(b'\\x00')
                            if user == b'alice%251' and pwd == b'p%26%2B':
                                resp = b'\\x00' * 8 + enc_tlv(3, TOKEN)
                                send_v1(conn, 0x01, resp)
                            else:
                                send_v1(conn, 0x01, struct.pack('>II', 5, 0))
                        elif cmd == 0x03:
                            if payload[:32] == TOKEN:
                                resp = b'\\x00\\x00\\x00\\x00' + enc_tlv(1, bytes([10, 88, 0, 42, 0]))
                                send_v1(conn, 0x03, resp)
                            else:
                                send_v1(conn, 0x03, b'\\x01\\x00\\x00\\x00')
                        elif cmd == 0x06:
                            send_v1(conn, 0x06, b'\\x00\\x00\\x00\\x00')
                elif first4 == V1_MAGIC:
                    rest = recv_exact(conn, 4)
                    if not rest:
                        return
                    ver, cmd, plen = struct.unpack('>BBH', rest)
                    payload = recv_exact(conn, plen)
                    if cmd == 0x64 and payload == TOKEN:
                        send_v1(conn, 0x64, b'\\x00')
                    else:
                        send_v1(conn, 0x64, b'\\x01')
                        return
                    # Data loop: echo 0x66 IPv4 packets and 0x65 keepalives
                    while True:
                        hdr = recv_exact(conn, 8)
                        if not hdr:
                            break
                        if hdr[:4] != V1_MAGIC:
                            break
                        ver, cmd, plen = struct.unpack('>BBH', hdr[4:8])
                        payload = recv_exact(conn, plen)
                        if payload is None:
                            break
                        if cmd == 0x66:
                            send_v1(conn, 0x66, payload)
                        elif cmd == 0x65:
                            send_v1(conn, 0x65, b'')
            except Exception:
                pass
            finally:
                try:
                    conn.close()
                except Exception:
                    pass

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=sys.argv[1], keyfile=sys.argv[2])
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(('127.0.0.1', 0))
        port = srv.getsockname()[1]
        srv.listen(16)
        print(f'PORT={port}', flush=True)
        while True:
            raw_conn, _ = srv.accept()
            try:
                tls_conn = ctx.wrap_socket(raw_conn, server_side=True)
                threading.Thread(target=handle_client, args=(tls_conn,), daemon=True).start()
            except Exception:
                raw_conn.close()
        """
        try pythonScript.write(toFile: scriptPath, atomically: true, encoding: .utf8)

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        proc.arguments = [scriptPath, certPath, keyPath]
        let outPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = Pipe()
        try proc.run()
        self.serverProcess = proc

        // Read PORT=<num>
        let lineData = outPipe.fileHandleForReading.availableData
        let text = String(data: lineData, encoding: .utf8) ?? ""
        guard let line = text.split(separator: "\n").first(where: { $0.hasPrefix("PORT=") }),
              let p = UInt16(line.dropFirst(5).trimmingCharacters(in: .whitespacesAndNewlines)) else {
            throw XCTSkip("Mock gateway failed to output port: \(text)")
        }
        self.port = p
    }

    override func tearDownWithError() throws {
        serverProcess?.terminate()
        serverProcess?.waitUntilExit()
        serverProcess = nil
        if let dir = tempDir {
            try? FileManager.default.removeItem(at: dir)
        }
        try super.tearDownWithError()
    }

    func testFullHandshakeAndBidirectionalIPv4Echo() throws {
        let cfg = UniVPNConfig(
            host: "127.0.0.1",
            port: port,
            username: "alice%1",
            password: "p&+",
            domain: "corp",
            allowInsecureTLS: true,
            allowLegacyTLS: false,
            useDataZeroPrefix: true,
            verboseProtocolLogs: true,
            testOnly: true
        )
        let engine = UniVPNClientEngine(config: cfg)

        let echoExp = expectation(description: "IPv4 packet echoed back")
        let disconnectExp = expectation(description: "clean disconnect state")

        var outbound = Data(repeating: 0, count: 48)
        outbound[0] = 0x45
        outbound[2] = 0; outbound[3] = 48
        outbound[12] = 10; outbound[13] = 88; outbound[14] = 0; outbound[15] = 42
        outbound[16] = 10; outbound[17] = 0; outbound[18] = 0; outbound[19] = 1
        outbound[20] = 0xDE; outbound[21] = 0xAD; outbound[22] = 0xBE; outbound[23] = 0xEF

        var receivedPacket: Data?
        engine.onInboundIPv4 = { pkt in
            receivedPacket = pkt
            echoExp.fulfill()
        }
        engine.onState = { state in
            if case .disconnected = state {
                disconnectExp.fulfill()
            }
        }

        try engine.connect(timeout: 10)
        XCTAssertEqual(engine.currentVIP(), "10.88.0.42")
        XCTAssertFalse(engine.currentCertFingerprint().isEmpty)

        try engine.sendOutboundIPv4(outbound)
        wait(for: [echoExp], timeout: 5)
        XCTAssertEqual(receivedPacket, outbound)

        engine.disconnect()
        wait(for: [disconnectExp], timeout: 5)
    }

    func testInvalidPasswordFailsCleanly() {
        let cfg = UniVPNConfig(
            host: "127.0.0.1",
            port: port,
            username: "alice%1",
            password: "wrong",
            domain: "corp",
            allowInsecureTLS: true,
            testOnly: true
        )
        let engine = UniVPNClientEngine(config: cfg)
        XCTAssertThrowsError(try engine.connect(timeout: 10)) { err in
            XCTAssertEqual(err as? WireCodecError, .authFailed(code: 5))
        }
    }

    func testSelfSignedCertRejectedWhenInsecureDisabled() {
        let cfg = UniVPNConfig(
            host: "127.0.0.1",
            port: port,
            username: "alice%1",
            password: "p&+",
            domain: "corp",
            allowInsecureTLS: false,
            testOnly: true
        )
        let engine = UniVPNClientEngine(config: cfg)
        XCTAssertThrowsError(try engine.connect(timeout: 10)) { err in
            let desc = err.localizedDescription
            XCTAssertTrue(desc.contains("证书"), "Expected cert error, got: \(desc)")
        }
    }

    func testLegacyGatewayEndToEndWithLEACLAndSmallPacketPadding() throws {
        let certPath = tempDir.appendingPathComponent("server.crt").path
        let keyPath = tempDir.appendingPathComponent("server.key").path
        let legacyScript = tempDir.appendingPathComponent("mock_legacy.py").path

        let script = """
        import socket, ssl, struct, sys, threading

        V1_MAGIC = b'\\xc1\\x92\\xa4\\xd6'
        LEGACY_MAGIC = b'\\xfe\\xfc\\xef\\xbe'
        UID = 0x11223344

        def recv_exact(conn, n):
            buf = bytearray()
            while len(buf) < n:
                c = conn.recv(n - len(buf))
                if not c:
                    return None
                buf.extend(c)
            return bytes(buf)

        def send_legacy(conn, sid, cmd, payload=b'', le_len=False):
            plen = struct.pack('<H' if le_len else '>H', len(payload))
            hdr = LEGACY_MAGIC + V1_MAGIC + struct.pack('>IH', sid, cmd) + plen
            conn.sendall(hdr + payload)

        def handle(conn):
            try:
                f4 = recv_exact(conn, 4)
                if not f4:
                    return
                if f4.startswith(b'GET '):
                    rest = conn.recv(4096).decode('utf-8', errors='replace')
                    full = f4.decode('utf-8', errors='replace') + rest
                    if 'UserName=alice' in full and 'Password=p%26%2B' in full:
                        resp = bytearray(48)
                        resp[0:4] = b'\\xf0\\xf0\\xf0\\xf0'
                        resp[44:48] = struct.pack('>I', UID)
                        conn.sendall(bytes(resp))
                    else:
                        conn.sendall(b'\\xf0\\xf0\\xf0\\xf0' + struct.pack('>i', -5) + b'\\r\\n')
                    return
                if f4 == LEGACY_MAGIC:
                    hdr_rest = recv_exact(conn, 12)
                    if not hdr_rest:
                        return
                    sid, cmd, plen = struct.unpack('>IHH', hdr_rest[4:12])
                    _ = recv_exact(conn, plen)
                    if cmd == 0x001D:
                        send_legacy(conn, 0x00FFFFFF, 0x001D, b'\\x00' * 16)
                        return
                    elif cmd == 0x0006:
                        # Reply with little-endian length quirk (100 bytes -> 0x64 0x00)
                        send_legacy(conn, sid, 0x0006, b'\\x00' * 100, le_len=True)
                    while True:
                        h = recv_exact(conn, 16)
                        if not h:
                            break
                        sid, cmd, plen = struct.unpack('>IHH', h[8:16])
                        payload = recv_exact(conn, plen)
                        if payload is None:
                            break
                        if cmd == 0x0003:
                            cfg = bytearray(188 + 12)
                            cfg[0:4] = bytes([10, 77, 0, 5])
                            cfg[4:8] = bytes([255, 255, 255, 0])
                            cfg[160:164] = bytes([10, 77, 0, 1])
                            cfg[184:188] = struct.pack('>I', 1)
                            cfg[188:192] = bytes([10, 77, 0, 0])
                            cfg[192:196] = bytes([255, 255, 0, 0])
                            send_legacy(conn, sid, 0x0003, bytes(cfg))
                        elif cmd == 0x0002:
                            # Echo with 2-byte vnic prefix
                            send_legacy(conn, sid, 0x0002, b'\\x00\\x00' + payload)
                        elif cmd == 0x0007:
                            send_legacy(conn, sid, 0x0007, b'')
            except Exception:
                pass
            finally:
                try:
                    conn.close()
                except Exception:
                    pass

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=sys.argv[1], keyfile=sys.argv[2])
        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(('127.0.0.1', 0))
        p = srv.getsockname()[1]
        srv.listen(16)
        print(f'PORT={p}', flush=True)
        while True:
            rc, _ = srv.accept()
            try:
                tc = ctx.wrap_socket(rc, server_side=True)
                threading.Thread(target=handle, args=(tc,), daemon=True).start()
            except Exception:
                rc.close()
        """
        try script.write(toFile: legacyScript, atomically: true, encoding: .utf8)

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        proc.arguments = [legacyScript, certPath, keyPath]
        let outPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = Pipe()
        try proc.run()
        defer {
            proc.terminate()
            proc.waitUntilExit()
        }

        let lineData = outPipe.fileHandleForReading.availableData
        let text = String(data: lineData, encoding: .utf8) ?? ""
        guard let line = text.split(separator: "\n").first(where: { $0.hasPrefix("PORT=") }),
              let legacyPort = UInt16(line.dropFirst(5).trimmingCharacters(in: .whitespacesAndNewlines)) else {
            return XCTFail("Legacy mock server failed to start: \(text)")
        }

        // 1. Wrong password fails cleanly with legacyAuthFailed(-5)
        let badEngine = UniVPNClientEngine(config: UniVPNConfig(
            host: "127.0.0.1",
            port: legacyPort,
            username: "alice",
            password: "wrong",
            allowInsecureTLS: true,
            testOnly: true
        ))
        XCTAssertThrowsError(try badEngine.connect(timeout: 10)) { err in
            XCTAssertEqual(err as? WireCodecError, .legacyAuthFailed(code: -5))
        }

        // 2. Valid login connects, parses routes/DNS, pads 40-byte TCP ACK to 44 bytes, and strips 2-byte prefix
        let engine = UniVPNClientEngine(config: UniVPNConfig(
            host: "127.0.0.1",
            port: legacyPort,
            username: "alice",
            password: "p&+",
            allowInsecureTLS: true,
            testOnly: true
        ))

        var capturedDetails: SessionDetails?
        engine.onSessionInfo = { details in
            capturedDetails = details
        }

        let echoExp = expectation(description: "Legacy padded TCP ACK echoed")
        var received: Data?
        engine.onInboundIPv4 = { pkt in
            received = pkt
            echoExp.fulfill()
        }

        try engine.connect(timeout: 10)
        XCTAssertEqual(capturedDetails?.protocolGeneration, "Legacy")
        XCTAssertEqual(capturedDetails?.vip, "10.77.0.5")
        XCTAssertEqual(capturedDetails?.gatewayDNS, ["10.77.0.1"])
        XCTAssertEqual(capturedDetails?.gatewayRoutes, ["10.77.0.0/16"])

        var bareAck = Data(repeating: 0, count: 40)
        bareAck[0] = 0x45
        bareAck[2] = 0; bareAck[3] = 40
        bareAck[9] = 6
        bareAck[32] = 5 << 4
        bareAck[33] = 0x10
        try engine.sendOutboundIPv4(bareAck)

        wait(for: [echoExp], timeout: 5)
        XCTAssertEqual(received?.count, 44, "40-byte TCP ACK must be padded to 44 bytes")
        engine.disconnect()
    }
}
