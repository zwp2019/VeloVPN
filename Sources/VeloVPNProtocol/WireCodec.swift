import Foundation
import CryptoKit

public enum WireCodecError: LocalizedError, Equatable {
    case payloadTooLarge(Int)
    case invalidMagic([UInt8])
    case invalidVersion(UInt8)
    case truncatedFrame
    case truncatedTLV
    case invalidCommand(expected: UInt8, got: UInt8)
    case unexpectedLegacyFrame(sessionID: UInt32, cmd: UInt16)
    case firstConnectRejected(status: UInt32)
    case authFailed(code: UInt32)
    case legacyAuthFailed(code: Int32)
    case kickedByGateway
    case missingSessionToken
    case invalidTokenLength(Int)
    case reqVIPFailed(code: UInt8)
    case missingVIP
    case dataConnectFailed(code: UInt8)
    case emptyPayload

    public var errorDescription: String? {
        switch self {
        case .payloadTooLarge(let n):
            return "协议负载过长 (\(n) 字节，最大 65535 字节)"
        case .invalidMagic(let bytes):
            let hex = bytes.map { String(format: "%02x", $0) }.joined(separator: " ")
            return "无效的协议魔数: [\(hex)]"
        case .invalidVersion(let v):
            return "不支持的协议版本: 0x\(String(format: "%02x", v))"
        case .truncatedFrame:
            return "协议帧数据不完整"
        case .truncatedTLV:
            return "TLV 字段数据不完整"
        case .invalidCommand(let expected, let got):
            return "响应命令字不匹配: 期望 0x\(String(format: "%02x", expected))，实际 0x\(String(format: "%02x", got))"
        case .unexpectedLegacyFrame(let sessionID, let cmd):
            return "网关返回了 Legacy 旧版协议帧 (sessionID=0x\(String(format: "%08x", sessionID)), cmd=0x\(String(format: "%04x", cmd)))"
        case .firstConnectRejected(let status):
            return "FirstConnect 握手被网关拒绝 (状态码: 0x\(String(format: "%08x", status)))"
        case .authFailed(let code):
            return "认证失败，请检查账号、密码或认证域 (错误码: \(code) / 0x\(String(format: "%08x", code)))"
        case .legacyAuthFailed(let code):
            if code == -5 {
                return "Legacy 网关认证失败：账号或密码错误 (错误码: -5)"
            }
            return "Legacy 网关认证失败 (错误码: \(code))"
        case .kickedByGateway:
            return "已被网关踢下线"
        case .missingSessionToken:
            return "认证响应中未找到会话令牌 (TLV 3)"
        case .invalidTokenLength(let n):
            return "会话令牌长度无效: \(n) 字节 (需要至少 32 字节)"
        case .reqVIPFailed(let code):
            return "请求虚拟 IP (REQVIP) 失败 (状态码: 0x\(String(format: "%02x", code)))"
        case .missingVIP:
            return "REQVIP 响应中未找到有效的 IPv4 地址 (TLV 1)"
        case .dataConnectFailed(let code):
            return "建立数据隧道 (DATA_CONNECT) 失败 (状态码: 0x\(String(format: "%02x", code)))"
        case .emptyPayload:
            return "响应负载为空"
        }
    }
}

public enum WireFrame: Equatable, Sendable {
    case v1(cmd: UInt8, payload: Data)
    case legacy(sessionID: UInt32, cmd: UInt16, payload: Data)
}

public struct TLVEntry: Equatable, Sendable {
    public let type: UInt16
    public let value: Data

    public init(type: UInt16, value: Data) {
        self.type = type
        self.value = value
    }
}

public struct VIPAssignment: Equatable, Sendable {
    public let ipv4: String
    public let extraTLVSummaries: [String]

    public init(ipv4: String, extraTLVSummaries: [String] = []) {
        self.ipv4 = ipv4
        self.extraTLVSummaries = extraTLVSummaries
    }
}

public struct LegacyNetworkConfig: Equatable, Sendable {
    public let vip: String
    public let mask: String
    public let dns: [String]
    public let routes: [String]

    public init(vip: String, mask: String, dns: [String] = [], routes: [String] = []) {
        self.vip = vip
        self.mask = mask
        self.dns = dns
        self.routes = routes
    }
}

public enum WireCodec {
    public static let v1Magic: [UInt8] = [0xC1, 0x92, 0xA4, 0xD6]
    public static let legacyMagic1: [UInt8] = [0xFE, 0xFC, 0xEF, 0xBE]
    public static let legacyAuthMagic: UInt32 = 0xF0F0F0F0
    public static let v1Version: UInt8 = 0x01

    public static let v1HeaderSize = 8
    public static let legacyHeaderSize = 16
    public static let legacyLenSanityLimit = 4096
    public static let firstConnectSize = 340
    public static let paddedDomainSize = 256
    public static let sessionTokenSize = 32
    public static let dataZeroPrefixSize = 8

    // V1 commands
    public static let cmdFirstConnectLegacy: UInt16 = 0x001D
    public static let cmdFirstConnectResp: UInt8 = 0x00
    public static let cmdAuth: UInt8 = 0x01
    public static let cmdReqVIP: UInt8 = 0x03
    public static let cmdControlKeepalive: UInt8 = 0x06
    public static let cmdV1Kickout: UInt8 = 0x32
    public static let cmdDataConnect: UInt8 = 0x64
    public static let cmdDataKeepalive: UInt8 = 0x65
    public static let cmdDataPacket: UInt8 = 0x66

    // Legacy commands
    public static let cmdLegacyData: UInt16 = 0x0002
    public static let cmdLegacyReqVIP: UInt16 = 0x0003
    public static let cmdLegacyACL: UInt16 = 0x0006
    public static let cmdLegacyKeepalive: UInt16 = 0x0007
    public static let cmdLegacyKickout: UInt16 = 0x0008

    public static func encodeUInt16BE(_ value: UInt16) -> [UInt8] {
        [UInt8((value >> 8) & 0xFF), UInt8(value & 0xFF)]
    }

    public static func encodeUInt32BE(_ value: UInt32) -> [UInt8] {
        [
            UInt8((value >> 24) & 0xFF),
            UInt8((value >> 16) & 0xFF),
            UInt8((value >> 8) & 0xFF),
            UInt8(value & 0xFF)
        ]
    }

    public static func readUInt16BE(_ data: Data, at offset: Int) -> UInt16 {
        let base = data.startIndex + offset
        return (UInt16(data[base]) << 8) | UInt16(data[base + 1])
    }

    public static func readUInt32BE(_ data: Data, at offset: Int) -> UInt32 {
        let base = data.startIndex + offset
        return (UInt32(data[base]) << 24)
            | (UInt32(data[base + 1]) << 16)
            | (UInt32(data[base + 2]) << 8)
            | UInt32(data[base + 3])
    }

    /// Encode a V1 frame: [C1 92 A4 D6][01][cmd: u8][payloadLen: u16 BE][payload]
    public static func encodeV1Frame(cmd: UInt8, payload: Data = Data()) throws -> Data {
        guard payload.count <= Int(UInt16.max) else {
            throw WireCodecError.payloadTooLarge(payload.count)
        }
        var data = Data(capacity: v1HeaderSize + payload.count)
        data.append(contentsOf: v1Magic)
        data.append(v1Version)
        data.append(cmd)
        data.append(contentsOf: encodeUInt16BE(UInt16(payload.count)))
        data.append(payload)
        return data
    }

    /// Encode a Legacy frame: [FE FC EF BE][C1 92 A4 D6][sessionID: u32 BE][cmd: u16 BE][payloadLen: u16 BE][payload]
    public static func encodeLegacyFrame(sessionID: UInt32, cmd: UInt16, payload: Data = Data()) throws -> Data {
        guard payload.count <= Int(UInt16.max) else {
            throw WireCodecError.payloadTooLarge(payload.count)
        }
        var data = Data(capacity: legacyHeaderSize + payload.count)
        data.append(contentsOf: legacyMagic1)
        data.append(contentsOf: v1Magic)
        data.append(contentsOf: encodeUInt32BE(sessionID))
        data.append(contentsOf: encodeUInt16BE(cmd))
        data.append(contentsOf: encodeUInt16BE(UInt16(payload.count)))
        data.append(payload)
        return data
    }

    /// Decode a single complete frame from a Data buffer (useful for tests).
    public static func decodeFrame(from data: Data) throws -> WireFrame {
        guard data.count >= 4 else {
            throw WireCodecError.truncatedFrame
        }
        let magic = Array(data.prefix(4))
        if magic == v1Magic {
            guard data.count >= v1HeaderSize else {
                throw WireCodecError.truncatedFrame
            }
            let version = data[data.startIndex + 4]
            guard version == v1Version else {
                throw WireCodecError.invalidVersion(version)
            }
            let cmd = data[data.startIndex + 5]
            let payloadLen = Int(readUInt16BE(data, at: 6))
            guard data.count >= v1HeaderSize + payloadLen else {
                throw WireCodecError.truncatedFrame
            }
            let payload = data.subdata(in: (data.startIndex + v1HeaderSize)..<(data.startIndex + v1HeaderSize + payloadLen))
            return .v1(cmd: cmd, payload: payload)
        } else if magic == legacyMagic1 {
            guard data.count >= legacyHeaderSize else {
                throw WireCodecError.truncatedFrame
            }
            let secondMagic = Array(data.subdata(in: (data.startIndex + 4)..<(data.startIndex + 8)))
            guard secondMagic == v1Magic else {
                throw WireCodecError.invalidMagic(secondMagic)
            }
            let sessionID = readUInt32BE(data, at: 8)
            let cmd = readUInt16BE(data, at: 12)
            let beLen = Int(readUInt16BE(data, at: 14))
            let leBase = data.startIndex + 14
            let leLen = Int(UInt16(data[leBase]) | (UInt16(data[leBase + 1]) << 8))
            let payloadLen = (beLen > legacyLenSanityLimit && leLen <= legacyLenSanityLimit) ? leLen : beLen
            guard data.count >= legacyHeaderSize + payloadLen else {
                throw WireCodecError.truncatedFrame
            }
            let payload = data.subdata(in: (data.startIndex + legacyHeaderSize)..<(data.startIndex + legacyHeaderSize + payloadLen))
            return .legacy(sessionID: sessionID, cmd: cmd, payload: payload)
        } else {
            throw WireCodecError.invalidMagic(magic)
        }
    }

    public static func encodeTLV(type: UInt16, value: Data) throws -> Data {
        guard value.count <= Int(UInt16.max) else {
            throw WireCodecError.payloadTooLarge(value.count)
        }
        var data = Data(capacity: 4 + value.count)
        data.append(contentsOf: encodeUInt16BE(type))
        data.append(contentsOf: encodeUInt16BE(UInt16(value.count)))
        data.append(value)
        return data
    }

    public static func parseTLVs(from data: Data, startingAt offset: Int) throws -> [TLVEntry] {
        guard offset <= data.count else {
            throw WireCodecError.truncatedTLV
        }
        var entries: [TLVEntry] = []
        var cursor = offset
        while cursor < data.count {
            guard cursor + 4 <= data.count else {
                throw WireCodecError.truncatedTLV
            }
            let tlvType = readUInt16BE(data, at: cursor)
            let tlvLen = Int(readUInt16BE(data, at: cursor + 2))
            cursor += 4
            guard cursor + tlvLen <= data.count else {
                throw WireCodecError.truncatedTLV
            }
            let value = data.subdata(in: (data.startIndex + cursor)..<(data.startIndex + cursor + tlvLen))
            entries.append(TLVEntry(type: tlvType, value: value))
            cursor += tlvLen
        }
        return entries
    }

    /// Pad UTF-8 domain string to exactly 256 zero-filled bytes (max 255 UTF-8 bytes so trailing NUL fits).
    public static func padDomain(_ domain: String) -> Data {
        var bytes = Array(domain.utf8)
        if bytes.count > paddedDomainSize - 1 {
            bytes = Array(bytes.prefix(paddedDomainSize - 1))
        }
        var data = Data(count: paddedDomainSize)
        data.replaceSubrange(0..<bytes.count, with: bytes)
        return data
    }

    /// Escape `%` -> `%25` FIRST, then `&` -> `%26`, then `+` -> `%2B`, then append trailing NUL byte.
    public static func escapeCredential(_ value: String) -> Data {
        let escaped = value
            .replacingOccurrences(of: "%", with: "%25")
            .replacingOccurrences(of: "&", with: "%26")
            .replacingOccurrences(of: "+", with: "%2B")
        var data = Data(escaped.utf8)
        data.append(0x00)
        return data
    }

    /// Deterministically derive a locally-administered unicast MAC string `XX-XX-XX-XX-XX-XX\0` from host + username.
    public static func deriveClientMAC(host: String, username: String) -> Data {
        let seed = Data("\(host):\(username)".utf8)
        let digest = Array(SHA256.hash(data: seed))
        var macBytes = Array(digest.prefix(6))
        // Set locally-administered bit (0x02) and clear multicast bit (0x01)
        macBytes[0] = (macBytes[0] & 0xFE) | 0x02
        let macString = macBytes.map { String(format: "%02X", $0) }.joined(separator: "-")
        var data = Data(macString.utf8)
        data.append(0x00)
        return data
    }

    /// Build exact 340-byte FirstConnect request:
    /// [FE FC EF BE] (4) + [C1 92 A4 D6] (4) + [00 00 00 00] (4) + [00 1D] (2) + [01 44] (2)
    /// + 64 zero bytes + padded domain (256) + [00 01 00 00] (4) = 340 bytes.
    public static func buildFirstConnect(domain: String) -> Data {
        var data = Data(capacity: firstConnectSize)
        data.append(contentsOf: legacyMagic1)                 // 4
        data.append(contentsOf: v1Magic)                      // 4 (total 8)
        data.append(contentsOf: [0x00, 0x00, 0x00, 0x00])     // 4 (total 12)
        data.append(contentsOf: encodeUInt16BE(cmdFirstConnectLegacy)) // 2 (total 14)
        data.append(contentsOf: [0x01, 0x44])                 // 2 (total 16; 324 bytes follow)
        data.append(Data(count: 64))                          // 64 (total 80)
        data.append(padDomain(domain))                        // 256 (total 336)
        data.append(contentsOf: [0x00, 0x01, 0x00, 0x00])     // 4 (total 340)
        return data
    }

    public static func validateFirstConnectResponse(payload: Data) throws {
        guard payload.count >= 4 else {
            throw WireCodecError.truncatedFrame
        }
        let status = readUInt32BE(payload, at: 0)
        guard status == 0 else {
            throw WireCodecError.firstConnectRejected(status: status)
        }
    }

    /// Build V1 AUTH (0x01) frame.
    public static func buildAuthRequest(
        domain: String,
        username: String,
        password: String,
        clientMAC: Data
    ) throws -> Data {
        var payload = Data()
        payload.append(padDomain(domain))
        payload.append(contentsOf: [0x00, 0x00, 0x00, 0x00])
        payload.append(try encodeTLV(type: 1, value: escapeCredential(username)))
        payload.append(try encodeTLV(type: 2, value: escapeCredential(password)))
        payload.append(try encodeTLV(type: 3, value: clientMAC))
        return try encodeV1Frame(cmd: cmdAuth, payload: payload)
    }

    /// Parse V1 AUTH response payload, returning the 32-byte session token from TLV 3.
    public static func parseAuthResponse(payload: Data) throws -> Data {
        guard payload.count >= 8 else {
            throw WireCodecError.truncatedFrame
        }
        let status = readUInt32BE(payload, at: 0)
        guard status == 0 else {
            throw WireCodecError.authFailed(code: status)
        }
        let tlvs = try parseTLVs(from: payload, startingAt: 8)
        guard let tokenTLV = tlvs.first(where: { $0.type == 3 }) else {
            throw WireCodecError.missingSessionToken
        }
        guard tokenTLV.value.count >= sessionTokenSize else {
            throw WireCodecError.invalidTokenLength(tokenTLV.value.count)
        }
        return tokenTLV.value.prefix(sessionTokenSize)
    }

    public static func buildReqVIPRequest(token: Data) throws -> Data {
        guard token.count >= sessionTokenSize else {
            throw WireCodecError.invalidTokenLength(token.count)
        }
        return try encodeV1Frame(cmd: cmdReqVIP, payload: token.prefix(sessionTokenSize))
    }

    public static func parseReqVIPResponse(payload: Data) throws -> VIPAssignment {
        guard payload.count >= 4 else {
            throw WireCodecError.truncatedFrame
        }
        let status = payload[payload.startIndex]
        guard status == 0x00 else {
            throw WireCodecError.reqVIPFailed(code: status)
        }
        let tlvs = try parseTLVs(from: payload, startingAt: 4)
        var vip: String?
        var extras: [String] = []
        for tlv in tlvs {
            if tlv.type == 1 && tlv.value.count >= 4 {
                let b = Array(tlv.value.prefix(4))
                vip = "\(b[0]).\(b[1]).\(b[2]).\(b[3])"
            } else {
                extras.append("TLV(\(tlv.type), len=\(tlv.value.count))")
            }
        }
        guard let assignedVIP = vip else {
            throw WireCodecError.missingVIP
        }
        return VIPAssignment(ipv4: assignedVIP, extraTLVSummaries: extras)
    }

    public static func buildDataConnectRequest(token: Data) throws -> Data {
        guard token.count >= sessionTokenSize else {
            throw WireCodecError.invalidTokenLength(token.count)
        }
        return try encodeV1Frame(cmd: cmdDataConnect, payload: token.prefix(sessionTokenSize))
    }

    public static func validateDataConnectResponse(payload: Data) throws {
        guard !payload.isEmpty else {
            throw WireCodecError.emptyPayload
        }
        let status = payload[payload.startIndex]
        guard status == 0x00 else {
            throw WireCodecError.dataConnectFailed(code: status)
        }
    }

    public static func buildControlKeepalive(token: Data, elapsedMs: UInt32) throws -> Data {
        guard token.count >= sessionTokenSize else {
            throw WireCodecError.invalidTokenLength(token.count)
        }
        var payload = Data(capacity: sessionTokenSize + 4)
        payload.append(token.prefix(sessionTokenSize))
        payload.append(contentsOf: encodeUInt32BE(elapsedMs))
        return try encodeV1Frame(cmd: cmdControlKeepalive, payload: payload)
    }

    public static func buildDataKeepalive() throws -> Data {
        try encodeV1Frame(cmd: cmdDataKeepalive, payload: Data())
    }

    public static func buildDataPacket(ipv4Packet: Data, useZeroPrefix: Bool) throws -> Data {
        if useZeroPrefix {
            var payload = Data(capacity: dataZeroPrefixSize + ipv4Packet.count)
            payload.append(Data(count: dataZeroPrefixSize))
            payload.append(ipv4Packet)
            return try encodeV1Frame(cmd: cmdDataPacket, payload: payload)
        } else {
            return try encodeV1Frame(cmd: cmdDataPacket, payload: ipv4Packet)
        }
    }

    /// Extract raw IPv4 packet from a 0x66 data frame payload (supports optional 8-byte zero prefix).
    public static func extractIPv4Packet(fromDataPayload payload: Data) -> Data? {
        if payload.count >= 28 {
            let prefix = payload.prefix(dataZeroPrefixSize)
            if prefix.allSatisfy({ $0 == 0x00 }) && ((payload[payload.startIndex + dataZeroPrefixSize] >> 4) == 4) {
                return payload.subdata(in: (payload.startIndex + dataZeroPrefixSize)..<payload.endIndex)
            }
        }
        if payload.count >= 20 && ((payload[payload.startIndex] >> 4) == 4) {
            return payload
        }
        return nil
    }

    public static func maskToken(_ token: Data) -> String {
        guard token.count >= 6 else { return "***" }
        let head = token.prefix(3).map { String(format: "%02x", $0) }.joined()
        let tail = token.suffix(2).map { String(format: "%02x", $0) }.joined()
        return "\(head)…\(tail) (\(token.count)B)"
    }

    // MARK: - Legacy Huawei SVN Protocol Helpers

    /// Escape query parameter value for Legacy HTTPS GET auth (no trailing NUL).
    public static func escapeLegacyQueryParam(_ value: String) -> String {
        var allowed = CharacterSet.alphanumerics
        allowed.insert(charactersIn: "-_.~")
        return value.addingPercentEncoding(withAllowedCharacters: allowed) ?? value
    }

    public static func buildLegacyAuthHTTPRequest(
        hostHeader: String,
        username: String,
        password: String,
        macNoDash: String
    ) -> Data {
        let u = escapeLegacyQueryParam(username)
        let p = escapeLegacyQueryParam(password)
        let path = "/netextension/netextensionlogin.html?SelectLanguage=0&UserName=\(u)&Password=\(p)&MacAddress=\(macNoDash)&SVN_Seco_AaA=1"
        let req = "GET \(path) HTTP/1.1\r\n"
            + "Accept: image/gif, image/x-xbitmap, image/jpeg, image/pjpeg, application/msword, application/vnd.ms-excel, application/vnd.ms-powerpoint, */*\r\n"
            + "Accept-Language: zh-cn\r\n"
            + "Accept-Encoding: gzip, deflate\r\n"
            + "User-Agent: Mozilla/4.0 (compatible; MSIE 6.0; NT 5.1; SV1; .NET CLR 2.0.50727)\r\n"
            + "OS=Windows64\r\n"
            + "Host: \(hostHeader)\r\n\r\n"
        return Data(req.utf8)
    }

    /// Parse binary Legacy auth response (`0xF0F0F0F0` magic, signed Int32 status at +4, UInt32 UserID at +44).
    public static func parseLegacyAuthResponse(_ data: Data) throws -> UInt32 {
        guard data.count >= 8 else {
            throw WireCodecError.truncatedFrame
        }
        let magic = readUInt32BE(data, at: 0)
        guard magic == legacyAuthMagic else {
            let first4 = Array(data.prefix(4))
            throw WireCodecError.invalidMagic(first4)
        }
        let status = Int32(bitPattern: readUInt32BE(data, at: 4))
        guard status >= 0 else {
            throw WireCodecError.legacyAuthFailed(code: status)
        }
        guard data.count >= 48 else {
            throw WireCodecError.truncatedFrame
        }
        return readUInt32BE(data, at: 44)
    }

    /// Parse Legacy REQVIP (cmd 0x0003) fixed-layout response.
    public static func parseLegacyReqVIPResponse(_ payload: Data) throws -> LegacyNetworkConfig {
        guard payload.count >= 8 else {
            throw WireCodecError.truncatedFrame
        }
        let b = Array(payload)
        let vip = "\(b[0]).\(b[1]).\(b[2]).\(b[3])"
        let mask = "\(b[4]).\(b[5]).\(b[6]).\(b[7])"

        var dns: [String] = []
        if b.count >= 172 {
            for i in 0..<3 {
                let off = 160 + 4 * i
                if (b[off] | b[off + 1] | b[off + 2] | b[off + 3]) != 0 {
                    dns.append("\(b[off]).\(b[off + 1]).\(b[off + 2]).\(b[off + 3])")
                }
            }
        }

        var routes: [String] = []
        if b.count >= 188 {
            let count = Int(readUInt32BE(payload, at: 184))
            if count > 0 && count <= 0x400 && b.count >= 188 + 12 * count {
                for i in 0..<count {
                    let off = 188 + 12 * i
                    let ipBytes = Array(b[off..<(off + 4)])
                    let maskBytes = Array(b[(off + 4)..<(off + 8)])
                    if let cidr = CIDRRoute.fromIPv4AndMask(ip: ipBytes, mask: maskBytes) {
                        routes.append(cidr)
                    }
                }
            }
        }

        return LegacyNetworkConfig(vip: vip, mask: mask, dns: dns, routes: routes)
    }

    /// Strip optional 2-byte vnic prefix on inbound Legacy 0x0002 data payloads.
    public static func extractLegacyIPv4Packet(from payload: Data) -> Data? {
        if payload.count >= 20 && ((payload[payload.startIndex] >> 4) == 4) {
            return payload
        }
        if payload.count >= 22 && ((payload[payload.startIndex + 2] >> 4) == 4) {
            return payload.subdata(in: (payload.startIndex + 2)..<payload.endIndex)
        }
        return nil
    }
}
