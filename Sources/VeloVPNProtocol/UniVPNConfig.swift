import Foundation

public struct UniVPNConfig: Codable, Sendable {
    public var host: String
    public var port: UInt16
    public var username: String
    public var password: String
    public var domain: String
    public var allowInsecureTLS: Bool
    public var allowLegacyTLS: Bool
    public var splitRoutes: [String]
    public var useGatewayRoutes: Bool
    public var useDataZeroPrefix: Bool
    public var verboseProtocolLogs: Bool
    public var testOnly: Bool

    public init(
        host: String,
        port: UInt16 = 443,
        username: String,
        password: String,
        domain: String = "",
        allowInsecureTLS: Bool = false,
        allowLegacyTLS: Bool = false,
        splitRoutes: [String] = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],
        useGatewayRoutes: Bool = true,
        useDataZeroPrefix: Bool = true,
        verboseProtocolLogs: Bool = false,
        testOnly: Bool = false
    ) {
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        self.domain = domain
        self.allowInsecureTLS = allowInsecureTLS
        self.allowLegacyTLS = allowLegacyTLS
        self.splitRoutes = splitRoutes
        self.useGatewayRoutes = useGatewayRoutes
        self.useDataZeroPrefix = useDataZeroPrefix
        self.verboseProtocolLogs = verboseProtocolLogs
        self.testOnly = testOnly
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.host = try c.decode(String.self, forKey: .host)
        self.port = try c.decode(UInt16.self, forKey: .port)
        self.username = try c.decode(String.self, forKey: .username)
        self.password = try c.decode(String.self, forKey: .password)
        self.domain = try c.decodeIfPresent(String.self, forKey: .domain) ?? ""
        self.allowInsecureTLS = try c.decodeIfPresent(Bool.self, forKey: .allowInsecureTLS) ?? false
        self.allowLegacyTLS = try c.decodeIfPresent(Bool.self, forKey: .allowLegacyTLS) ?? false
        self.splitRoutes = try c.decodeIfPresent([String].self, forKey: .splitRoutes) ?? ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
        self.useGatewayRoutes = try c.decodeIfPresent(Bool.self, forKey: .useGatewayRoutes) ?? true
        self.useDataZeroPrefix = try c.decodeIfPresent(Bool.self, forKey: .useDataZeroPrefix) ?? true
        self.verboseProtocolLogs = try c.decodeIfPresent(Bool.self, forKey: .verboseProtocolLogs) ?? false
        self.testOnly = try c.decodeIfPresent(Bool.self, forKey: .testOnly) ?? false
    }
}

public enum ConnectionState: Codable, Equatable, Sendable {
    case disconnected
    case connecting
    case authenticating
    case requestingVIP
    case openingDataChannel
    case connected
    case disconnecting
    case failed(String)

    public var displayText: String {
        switch self {
        case .disconnected: return "未连接"
        case .connecting: return "连接网关中…"
        case .authenticating: return "正在认证…"
        case .requestingVIP: return "正在分配虚拟 IP…"
        case .openingDataChannel: return "建立数据隧道…"
        case .connected: return "已连接"
        case .disconnecting: return "正在断开…"
        case .failed: return "连接失败"
        }
    }

    public var isTransitioning: Bool {
        switch self {
        case .connecting, .authenticating, .requestingVIP, .openingDataChannel, .disconnecting:
            return true
        default:
            return false
        }
    }

    public var isActive: Bool {
        switch self {
        case .connected, .connecting, .authenticating, .requestingVIP, .openingDataChannel:
            return true
        default:
            return false
        }
    }
}

public enum IPCEvent: Codable, Sendable {
    case helperReady(version: String)
    case state(ConnectionState)
    case sessionInfo(
        vip: String,
        interfaceName: String?,
        routes: [String],
        serverCertFingerprint: String,
        protocolGeneration: String? = nil
    )
    case stats(txBytes: UInt64, rxBytes: UInt64, txPackets: UInt64, rxPackets: UInt64)
    case log(level: String, message: String, timestamp: Double)
}

public struct IPCCommand: Codable, Sendable {
    public var cmd: String
    public var config: UniVPNConfig?

    public init(cmd: String, config: UniVPNConfig? = nil) {
        self.cmd = cmd
        self.config = config
    }

    public static let disconnect = IPCCommand(cmd: "disconnect")
    public static let ping = IPCCommand(cmd: "ping")
    public static func connect(_ config: UniVPNConfig) -> IPCCommand {
        IPCCommand(cmd: "connect", config: config)
    }
}

public struct CIDRRoute: Equatable, Sendable {
    public let network: String
    public let prefixLength: Int
    public let normalized: String

    public static func parse(_ raw: String) -> CIDRRoute? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let parts = trimmed.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2 else { return nil }

        let ipPart = String(parts[0])
        guard let prefix = Int(parts[1]), (0...32).contains(prefix) else {
            return nil
        }

        let octets = ipPart.split(separator: ".", omittingEmptySubsequences: false)
        guard octets.count == 4 else { return nil }
        var nums: [UInt8] = []
        nums.reserveCapacity(4)
        for o in octets {
            guard let v = UInt8(o) else { return nil }
            nums.append(v)
        }

        let rawIP: UInt32 = (UInt32(nums[0]) << 24)
            | (UInt32(nums[1]) << 16)
            | (UInt32(nums[2]) << 8)
            | UInt32(nums[3])
        let mask: UInt32 = prefix == 0 ? 0 : (UInt32.max << (32 - prefix))
        let netIP = rawIP & mask
        let normalizedIP = "\((netIP >> 24) & 0xFF).\((netIP >> 16) & 0xFF).\((netIP >> 8) & 0xFF).\(netIP & 0xFF)"

        return CIDRRoute(
            network: normalizedIP,
            prefixLength: prefix,
            normalized: "\(normalizedIP)/\(prefix)"
        )
    }

    public static func fromIPv4AndMask(ip: [UInt8], mask: [UInt8]) -> String? {
        guard ip.count == 4 && mask.count == 4 else { return nil }
        let maskVal: UInt32 = (UInt32(mask[0]) << 24)
            | (UInt32(mask[1]) << 16)
            | (UInt32(mask[2]) << 8)
            | UInt32(mask[3])
        // Validate contiguous prefix mask
        let inverted = ~maskVal
        guard (inverted & (inverted &+ 1)) == 0 else { return nil }
        let prefix = maskVal.nonzeroBitCount
        let ipVal: UInt32 = (UInt32(ip[0]) << 24)
            | (UInt32(ip[1]) << 16)
            | (UInt32(ip[2]) << 8)
            | UInt32(ip[3])
        let netVal = ipVal & maskVal
        let netStr = "\((netVal >> 24) & 0xFF).\((netVal >> 16) & 0xFF).\((netVal >> 8) & 0xFF).\(netVal & 0xFF)"
        return "\(netStr)/\(prefix)"
    }
}
