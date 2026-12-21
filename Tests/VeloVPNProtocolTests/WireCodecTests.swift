import XCTest
@testable import VeloVPNProtocol

final class WireCodecTests: XCTestCase {
    func testFirstConnectExact340ByteLayout() {
        let fc = WireCodec.buildFirstConnect(domain: "corp")
        XCTAssertEqual(fc.count, 340)

        let bytes = Array(fc)
        XCTAssertEqual(Array(bytes[0..<4]), [0xFE, 0xFC, 0xEF, 0xBE])
        XCTAssertEqual(Array(bytes[4..<8]), [0xC1, 0x92, 0xA4, 0xD6])
        XCTAssertEqual(Array(bytes[8..<12]), [0x00, 0x00, 0x00, 0x00])
        XCTAssertEqual(Array(bytes[12..<14]), [0x00, 0x1D])
        XCTAssertEqual(Array(bytes[14..<16]), [0x01, 0x44])
        XCTAssertTrue(bytes[16..<80].allSatisfy { $0 == 0x00 })
        XCTAssertEqual(Array(bytes[80..<84]), Array("corp".utf8))
        XCTAssertTrue(bytes[84..<336].allSatisfy { $0 == 0x00 })
        XCTAssertEqual(Array(bytes[336..<340]), [0x00, 0x01, 0x00, 0x00])
    }

    func testV1AndLegacyFrameRoundTrip() throws {
        let payload = Data([0x01, 0x02, 0x03, 0x04])
        let v1Data = try WireCodec.encodeV1Frame(cmd: WireCodec.cmdReqVIP, payload: payload)
        XCTAssertEqual(v1Data.count, 8 + payload.count)
        let decodedV1 = try WireCodec.decodeFrame(from: v1Data)
        XCTAssertEqual(decodedV1, .v1(cmd: WireCodec.cmdReqVIP, payload: payload))

        let legacyData = try WireCodec.encodeLegacyFrame(sessionID: 0x12345678, cmd: 0x001D, payload: payload)
        XCTAssertEqual(legacyData.count, 16 + payload.count)
        let decodedLegacy = try WireCodec.decodeFrame(from: legacyData)
        XCTAssertEqual(decodedLegacy, .legacy(sessionID: 0x12345678, cmd: 0x001D, payload: payload))
    }

    func testTLVRoundTrip() throws {
        var buf = Data()
        buf.append(try WireCodec.encodeTLV(type: 1, value: Data("alice\0".utf8)))
        buf.append(try WireCodec.encodeTLV(type: 2, value: Data([0xAA, 0xBB])))
        buf.append(try WireCodec.encodeTLV(type: 3, value: Data(repeating: 0x42, count: 32)))

        let tlvs = try WireCodec.parseTLVs(from: buf, startingAt: 0)
        XCTAssertEqual(tlvs.count, 3)
        XCTAssertEqual(tlvs[0].type, 1)
        XCTAssertEqual(tlvs[0].value, Data("alice\0".utf8))
        XCTAssertEqual(tlvs[1].type, 2)
        XCTAssertEqual(tlvs[1].value, Data([0xAA, 0xBB]))
        XCTAssertEqual(tlvs[2].type, 3)
        XCTAssertEqual(tlvs[2].value.count, 32)
    }

    func testCredentialEscapingOrderNoDoubleEscape() {
        let escaped = WireCodec.escapeCredential("a%b&c+d%26")
        XCTAssertEqual(escaped, Data("a%25b%26c%2Bd%2526\0".utf8))
    }

    func testDeterministicClientMACFormat() {
        let mac1 = WireCodec.deriveClientMAC(host: "vpn.example.com", username: "alice")
        let mac2 = WireCodec.deriveClientMAC(host: "vpn.example.com", username: "alice")
        let mac3 = WireCodec.deriveClientMAC(host: "vpn.example.com", username: "bob")
        XCTAssertEqual(mac1, mac2)
        XCTAssertNotEqual(mac1, mac3)
        XCTAssertEqual(mac1.last, 0x00)
        let macStr = String(data: mac1.dropLast(), encoding: .utf8)!
        let regex = try! NSRegularExpression(pattern: "^[0-9A-F]{2}(-[0-9A-F]{2}){5}$")
        XCTAssertNotNil(regex.firstMatch(in: macStr, range: NSRange(location: 0, length: macStr.utf16.count)))
        // Locally administered unicast bit check: first octet & 0x03 == 0x02
        let firstOctet = UInt8(macStr.prefix(2), radix: 16)!
        XCTAssertEqual(firstOctet & 0x03, 0x02)
    }

    func testAuthRequestAndResponseCodec() throws {
        let mac = WireCodec.deriveClientMAC(host: "gw.local", username: "u%1")
        let reqData = try WireCodec.buildAuthRequest(domain: "d1", username: "u%1", password: "p&+", clientMAC: mac)
        guard case .v1(let cmd, let payload) = try WireCodec.decodeFrame(from: reqData) else {
            return XCTFail("Expected V1 frame")
        }
        XCTAssertEqual(cmd, WireCodec.cmdAuth)
        XCTAssertEqual(payload.subdata(in: 0..<2), Data("d1".utf8))
        XCTAssertEqual(Array(payload.subdata(in: 256..<260)), [0, 0, 0, 0])
        let tlvs = try WireCodec.parseTLVs(from: payload, startingAt: 260)
        XCTAssertEqual(tlvs.count, 3)
        XCTAssertEqual(tlvs[0], TLVEntry(type: 1, value: Data("u%251\0".utf8)))
        XCTAssertEqual(tlvs[1], TLVEntry(type: 2, value: Data("p%26%2B\0".utf8)))
        XCTAssertEqual(tlvs[2], TLVEntry(type: 3, value: mac))

        // Valid AUTH response
        var respPayload = Data([0, 0, 0, 0, 0, 0, 0, 0])
        let expectedToken = Data((0..<32).map { UInt8($0 + 1) })
        respPayload.append(try WireCodec.encodeTLV(type: 3, value: expectedToken))
        let parsedToken = try WireCodec.parseAuthResponse(payload: respPayload)
        XCTAssertEqual(parsedToken, expectedToken)

        // Rejected AUTH response
        let failPayload = Data([0, 0, 0, 5, 0, 0, 0, 0])
        XCTAssertThrowsError(try WireCodec.parseAuthResponse(payload: failPayload)) { err in
            XCTAssertEqual(err as? WireCodecError, .authFailed(code: 5))
        }
    }

    func testReqVIPAndDataConnectCodecs() throws {
        let token = Data(repeating: 0xAB, count: 32)
        let req = try WireCodec.buildReqVIPRequest(token: token)
        XCTAssertEqual(try WireCodec.decodeFrame(from: req), .v1(cmd: WireCodec.cmdReqVIP, payload: token))

        var respPayload = Data([0, 0, 0, 0])
        respPayload.append(try WireCodec.encodeTLV(type: 1, value: Data([10, 88, 0, 42, 0])))
        respPayload.append(try WireCodec.encodeTLV(type: 2, value: Data([255, 255, 255, 0])))
        let vip = try WireCodec.parseReqVIPResponse(payload: respPayload)
        XCTAssertEqual(vip.ipv4, "10.88.0.42")
        XCTAssertEqual(vip.extraTLVSummaries, ["TLV(2, len=4)"])

        let dcReq = try WireCodec.buildDataConnectRequest(token: token)
        XCTAssertEqual(try WireCodec.decodeFrame(from: dcReq), .v1(cmd: WireCodec.cmdDataConnect, payload: token))
        XCTAssertNoThrow(try WireCodec.validateDataConnectResponse(payload: Data([0x00])))
        XCTAssertThrowsError(try WireCodec.validateDataConnectResponse(payload: Data([0x01])))
    }

    func testKeepaliveAndDataPacketCodecs() throws {
        let token = Data(repeating: 0xCD, count: 32)
        let ctrlKA = try WireCodec.buildControlKeepalive(token: token, elapsedMs: 12345)
        guard case .v1(let cCmd, let cPayload) = try WireCodec.decodeFrame(from: ctrlKA) else {
            return XCTFail("Expected V1 control keepalive")
        }
        XCTAssertEqual(cCmd, WireCodec.cmdControlKeepalive)
        XCTAssertEqual(cPayload.count, 36)
        XCTAssertEqual(WireCodec.readUInt32BE(cPayload, at: 32), 12345)

        let dataKA = try WireCodec.buildDataKeepalive()
        XCTAssertEqual(try WireCodec.decodeFrame(from: dataKA), .v1(cmd: WireCodec.cmdDataKeepalive, payload: Data()))

        // Minimal 20-byte IPv4 header
        var ipv4 = Data(repeating: 0, count: 24)
        ipv4[0] = 0x45
        ipv4[12] = 10; ipv4[13] = 88; ipv4[14] = 0; ipv4[15] = 42
        ipv4[16] = 10; ipv4[17] = 0; ipv4[18] = 0; ipv4[19] = 1

        let withPrefix = try WireCodec.buildDataPacket(ipv4Packet: ipv4, useZeroPrefix: true)
        guard case .v1(let dCmd1, let dPayload1) = try WireCodec.decodeFrame(from: withPrefix) else {
            return XCTFail("Expected V1 data frame")
        }
        XCTAssertEqual(dCmd1, WireCodec.cmdDataPacket)
        XCTAssertEqual(dPayload1.count, 8 + ipv4.count)
        XCTAssertEqual(WireCodec.extractIPv4Packet(fromDataPayload: dPayload1), ipv4)

        let withoutPrefix = try WireCodec.buildDataPacket(ipv4Packet: ipv4, useZeroPrefix: false)
        guard case .v1(let dCmd2, let dPayload2) = try WireCodec.decodeFrame(from: withoutPrefix) else {
            return XCTFail("Expected V1 data frame")
        }
        XCTAssertEqual(dCmd2, WireCodec.cmdDataPacket)
        XCTAssertEqual(WireCodec.extractIPv4Packet(fromDataPayload: dPayload2), ipv4)
    }

    func testCIDRRouteParsing() {
        let r1 = CIDRRoute.parse("10.0.0.1/8")
        XCTAssertEqual(r1?.normalized, "10.0.0.0/8")
        XCTAssertEqual(CIDRRoute.parse("192.168.1.0/24")?.normalized, "192.168.1.0/24")
        XCTAssertEqual(CIDRRoute.fromIPv4AndMask(ip: [10, 20, 3, 5], mask: [255, 255, 0, 0]), "10.20.0.0/16")
        XCTAssertNil(CIDRRoute.fromIPv4AndMask(ip: [10, 0, 0, 1], mask: [255, 0, 255, 0]))
        XCTAssertNil(CIDRRoute.parse("invalid"))
        XCTAssertNil(CIDRRoute.parse("10.0.0.1/33"))
        XCTAssertNil(CIDRRoute.parse("999.0.0.1/24"))
    }

    func testLegacyAuthResponseParsing() throws {
        // Error response -5
        var errResp = Data()
        errResp.append(contentsOf: WireCodec.encodeUInt32BE(WireCodec.legacyAuthMagic))
        errResp.append(contentsOf: WireCodec.encodeUInt32BE(UInt32(bitPattern: Int32(-5))))
        errResp.append(contentsOf: [0x0D, 0x0A])
        XCTAssertThrowsError(try WireCodec.parseLegacyAuthResponse(errResp)) { err in
            XCTAssertEqual(err as? WireCodecError, .legacyAuthFailed(code: -5))
        }

        // Success response with UserID at +44
        var okResp = Data(count: 48)
        okResp.replaceSubrange(0..<4, with: WireCodec.encodeUInt32BE(WireCodec.legacyAuthMagic))
        okResp.replaceSubrange(44..<48, with: WireCodec.encodeUInt32BE(0x12AB34CD))
        XCTAssertEqual(try WireCodec.parseLegacyAuthResponse(okResp), 0x12AB34CD)
    }

    func testLegacyACLLittleEndianLengthQuirk() throws {
        // Simulate payload length = 4 written in little-endian: [0x04, 0x00] -> BE is 0x0400 (1024 <= 4096)
        // Use length = 100 in LE: [0x64, 0x00] -> BE is 0x6400 (25600 > 4096), LE is 100 (<= 4096)
        var frame = Data()
        frame.append(contentsOf: WireCodec.legacyMagic1)
        frame.append(contentsOf: WireCodec.v1Magic)
        frame.append(contentsOf: WireCodec.encodeUInt32BE(0x00010203))
        frame.append(contentsOf: WireCodec.encodeUInt16BE(WireCodec.cmdLegacyACL))
        frame.append(contentsOf: [0x64, 0x00]) // 100 in little-endian
        frame.append(Data(repeating: 0x55, count: 100))

        guard case .legacy(let sid, let cmd, let payload) = try WireCodec.decodeFrame(from: frame) else {
            return XCTFail("Expected legacy frame")
        }
        XCTAssertEqual(sid, 0x00010203)
        XCTAssertEqual(cmd, WireCodec.cmdLegacyACL)
        XCTAssertEqual(payload.count, 100)
    }

    func testLegacyReqVIPParsingAndPrefixStrip() throws {
        var payload = Data(count: 188 + 24)
        payload.replaceSubrange(0..<4, with: [10, 66, 0, 9])          // VIP
        payload.replaceSubrange(4..<8, with: [255, 255, 255, 0])      // Mask
        payload.replaceSubrange(160..<164, with: [10, 66, 0, 1])      // DNS 1
        payload.replaceSubrange(164..<168, with: [10, 66, 0, 2])      // DNS 2
        payload.replaceSubrange(184..<188, with: WireCodec.encodeUInt32BE(2)) // 2 routes
        payload.replaceSubrange(188..<192, with: [172, 16, 0, 0])
        payload.replaceSubrange(192..<196, with: [255, 240, 0, 0])
        payload.replaceSubrange(200..<204, with: [192, 168, 100, 0])
        payload.replaceSubrange(204..<208, with: [255, 255, 255, 0])

        let cfg = try WireCodec.parseLegacyReqVIPResponse(payload)
        XCTAssertEqual(cfg.vip, "10.66.0.9")
        XCTAssertEqual(cfg.mask, "255.255.255.0")
        XCTAssertEqual(cfg.dns, ["10.66.0.1", "10.66.0.2"])
        XCTAssertEqual(cfg.routes, ["172.16.0.0/12", "192.168.100.0/24"])

        // Strip 2-byte prefix on Legacy data payload
        var ip = Data(repeating: 0, count: 20)
        ip[0] = 0x45
        var prefixed = Data([0x00, 0x00])
        prefixed.append(ip)
        XCTAssertEqual(WireCodec.extractLegacyIPv4Packet(from: prefixed), ip)
        XCTAssertEqual(WireCodec.extractLegacyIPv4Packet(from: ip), ip)
    }

    func testPacketPadderTCPAckAndSmallUDP() {
        // Bare 40-byte TCP ACK packet
        var tcpAck = [UInt8](repeating: 0, count: 40)
        tcpAck[0] = 0x45 // IPv4, IHL=20
        tcpAck[2] = 0; tcpAck[3] = 40
        tcpAck[9] = 6 // TCP
        tcpAck[12] = 10; tcpAck[13] = 0; tcpAck[14] = 0; tcpAck[15] = 2
        tcpAck[16] = 10; tcpAck[17] = 0; tcpAck[18] = 0; tcpAck[19] = 1
        tcpAck[32] = 5 << 4 // data offset = 20
        tcpAck[33] = 0x10 // ACK flag
        let ipSum0 = PacketPadder.checksum(Array(tcpAck[0..<20]))
        tcpAck[10] = UInt8(ipSum0 >> 8); tcpAck[11] = UInt8(ipSum0 & 0xFF)
        let tSum0 = PacketPadder.tcpChecksum(src: Array(tcpAck[12..<16]), dst: Array(tcpAck[16..<20]), segment: Array(tcpAck[20..<40]))
        tcpAck[36] = UInt8(tSum0 >> 8); tcpAck[37] = UInt8(tSum0 & 0xFF)

        let paddedTCP = Array(PacketPadder.pad(Data(tcpAck)))
        XCTAssertEqual(paddedTCP.count, 44)
        XCTAssertEqual(paddedTCP[32], 6 << 4)
        XCTAssertEqual(Array(paddedTCP[40..<44]), [0x01, 0x01, 0x01, 0x01])
        XCTAssertEqual(PacketPadder.checksum(Array(paddedTCP[0..<20])), 0)
        XCTAssertEqual(PacketPadder.tcpChecksum(src: Array(paddedTCP[12..<16]), dst: Array(paddedTCP[16..<20]), segment: Array(paddedTCP[20..<44])), 0)

        // Small 28-byte UDP packet -> padded via IP NOP options to >40 bytes (44 bytes)
        var udp = [UInt8](repeating: 0, count: 28)
        udp[0] = 0x45
        udp[2] = 0; udp[3] = 28
        udp[9] = 17
        let paddedUDP = Array(PacketPadder.pad(Data(udp)))
        XCTAssertGreaterThan(paddedUDP.count, 40)
        XCTAssertEqual(paddedUDP.count % 4, 0)
        let newIHL = Int(paddedUDP[0] & 0x0F) * 4
        XCTAssertEqual(PacketPadder.checksum(Array(paddedUDP[0..<newIHL])), 0)

        // Larger packet untouched
        var big = Data(repeating: 0, count: 60)
        big[0] = 0x45
        XCTAssertEqual(PacketPadder.pad(big), big)
    }

    func testDNSQueryAndARecordParsing() {
        let query = DNSResolver.buildDNSQuery(host: "vpn.example.com", id: 0x1234)
        XCTAssertEqual(query[0], 0x12)
        XCTAssertEqual(query[1], 0x34)
        XCTAssertTrue(query.count > 12)

        // Synthesize DNS response matching query with compression pointer 0xC0 0x0C -> 203.0.113.10
        var resp = Data()
        resp.append(contentsOf: [0x12, 0x34]) // ID
        resp.append(contentsOf: [0x81, 0x80]) // QR=1, RD=1, RA=1, RCODE=0
        resp.append(contentsOf: [0x00, 0x01]) // QDCOUNT=1
        resp.append(contentsOf: [0x00, 0x01]) // ANCOUNT=1
        resp.append(contentsOf: [0x00, 0x00, 0x00, 0x00])
        resp.append(query.subdata(in: 12..<query.count)) // Question section
        resp.append(contentsOf: [0xC0, 0x0C]) // Name pointer
        resp.append(contentsOf: [0x00, 0x01, 0x00, 0x01]) // A, IN
        resp.append(contentsOf: [0x00, 0x00, 0x01, 0x2C]) // TTL 300
        resp.append(contentsOf: [0x00, 0x04]) // RDLENGTH 4
        resp.append(contentsOf: [203, 0, 113, 10])

        XCTAssertEqual(DNSResolver.parseDNSARecord(response: resp, expectedID: 0x1234), "203.0.113.10")
        XCTAssertNil(DNSResolver.parseDNSARecord(response: resp, expectedID: 0x9999))
    }

    func testFakeIPv4Detection() {
        XCTAssertTrue(DNSResolver.isFakeIPv4("198.18.0.1"))
        XCTAssertTrue(DNSResolver.isFakeIPv4("198.18.0.23"))
        XCTAssertTrue(DNSResolver.isFakeIPv4("198.19.255.254"))
        XCTAssertFalse(DNSResolver.isFakeIPv4("198.17.255.255"))
        XCTAssertFalse(DNSResolver.isFakeIPv4("198.20.0.1"))
        XCTAssertFalse(DNSResolver.isFakeIPv4("203.0.113.10"))
        XCTAssertFalse(DNSResolver.isFakeIPv4("not-an-ip"))
        XCTAssertEqual(DNSResolver.extractBaseDomain(from: "vpn.example.com"), "example.com")
        XCTAssertEqual(DNSResolver.extractBaseDomain(from: "vpn.corp.com.cn"), "corp.com.cn")
        XCTAssertNil(DNSResolver.extractBaseDomain(from: "203.0.113.10"))
        XCTAssertNil(DNSResolver.extractBaseDomain(from: "localhost"))
    }

    func testIPCCommandAndEventSerialization() throws {
        let cfg = UniVPNConfig(host: "gw.test", port: 2000, username: "u", password: "p", allowInsecureTLS: true, testOnly: true)
        let cmdData = try JSONEncoder().encode(IPCCommand.connect(cfg))
        let decodedCmd = try JSONDecoder().decode(IPCCommand.self, from: cmdData)
        XCTAssertEqual(decodedCmd.cmd, "connect")
        XCTAssertEqual(decodedCmd.config?.host, "gw.test")
        XCTAssertEqual(decodedCmd.config?.port, 2000)

        let pingData = try JSONEncoder().encode(IPCCommand.ping)
        XCTAssertEqual(try JSONDecoder().decode(IPCCommand.self, from: pingData).cmd, "ping")

        let readyData = try JSONEncoder().encode(IPCEvent.helperReady(version: "1.1.0"))
        if case .helperReady(let v) = try JSONDecoder().decode(IPCEvent.self, from: readyData) {
            XCTAssertEqual(v, "1.1.0")
        } else {
            XCTFail("Expected helperReady event")
        }

        let infoData = try JSONEncoder().encode(IPCEvent.sessionInfo(
            vip: "10.0.0.2", interfaceName: "utun8", routes: ["10.0.0.0/8"], serverCertFingerprint: "ab:cd", protocolGeneration: "Legacy"
        ))
        if case .sessionInfo(let vip, _, _, _, let gen) = try JSONDecoder().decode(IPCEvent.self, from: infoData) {
            XCTAssertEqual(vip, "10.0.0.2")
            XCTAssertEqual(gen, "Legacy")
        } else {
            XCTFail("Expected sessionInfo event")
        }
    }
}
