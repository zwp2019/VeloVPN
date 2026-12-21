import Foundation
import Darwin

public struct UniVPNProfile: Codable, Identifiable, Equatable, Sendable {
    public var id: UUID
    public var name: String
    public var host: String
    public var port: String
    public var username: String
    public var password: String
    public var rememberPassword: Bool
    public var domain: String
    public var allowInsecureTLS: Bool
    public var allowLegacyTLS: Bool
    public var splitRoutesText: String
    public var useGatewayRoutes: Bool
    public var useDataZeroPrefix: Bool
    public var verboseProtocolLogs: Bool
    public var testOnly: Bool

    public init(
        id: UUID = UUID(),
        name: String = "默认网关",
        host: String = "",
        port: String = "443",
        username: String = "",
        password: String = "",
        rememberPassword: Bool = true,
        domain: String = "",
        allowInsecureTLS: Bool = true,
        allowLegacyTLS: Bool = false,
        splitRoutesText: String = "10.0.0.0/8\n172.16.0.0/12\n192.168.0.0/16",
        useGatewayRoutes: Bool = true,
        useDataZeroPrefix: Bool = true,
        verboseProtocolLogs: Bool = false,
        testOnly: Bool = false
    ) {
        self.id = id
        self.name = name
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        self.rememberPassword = rememberPassword
        self.domain = domain
        self.allowInsecureTLS = allowInsecureTLS
        self.allowLegacyTLS = allowLegacyTLS
        self.splitRoutesText = splitRoutesText
        self.useGatewayRoutes = useGatewayRoutes
        self.useDataZeroPrefix = useDataZeroPrefix
        self.verboseProtocolLogs = verboseProtocolLogs
        self.testOnly = testOnly
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try c.decodeIfPresent(UUID.self, forKey: .id) ?? UUID()
        self.name = try c.decodeIfPresent(String.self, forKey: .name) ?? "默认网关"
        self.host = try c.decodeIfPresent(String.self, forKey: .host) ?? ""
        self.port = try c.decodeIfPresent(String.self, forKey: .port) ?? "443"
        self.username = try c.decodeIfPresent(String.self, forKey: .username) ?? ""
        self.password = try c.decodeIfPresent(String.self, forKey: .password) ?? ""
        self.rememberPassword = try c.decodeIfPresent(Bool.self, forKey: .rememberPassword) ?? true
        self.domain = try c.decodeIfPresent(String.self, forKey: .domain) ?? ""
        self.allowInsecureTLS = try c.decodeIfPresent(Bool.self, forKey: .allowInsecureTLS) ?? true
        self.allowLegacyTLS = try c.decodeIfPresent(Bool.self, forKey: .allowLegacyTLS) ?? false
        self.splitRoutesText = try c.decodeIfPresent(String.self, forKey: .splitRoutesText) ?? "10.0.0.0/8\n172.16.0.0/12\n192.168.0.0/16"
        self.useGatewayRoutes = try c.decodeIfPresent(Bool.self, forKey: .useGatewayRoutes) ?? true
        self.useDataZeroPrefix = try c.decodeIfPresent(Bool.self, forKey: .useDataZeroPrefix) ?? true
        self.verboseProtocolLogs = try c.decodeIfPresent(Bool.self, forKey: .verboseProtocolLogs) ?? false
        self.testOnly = try c.decodeIfPresent(Bool.self, forKey: .testOnly) ?? false
    }
}

public final class ProfileStore: ObservableObject {
    @Published public var profiles: [UniVPNProfile] = []
    private let fileURL: URL

    public init() {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        let dir = appSupport.appendingPathComponent("VeloVPN", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: nil)
        let targetURL = dir.appendingPathComponent("profiles.json")
        let legacyURL = appSupport
            .appendingPathComponent("UniVPNClient", isDirectory: true)
            .appendingPathComponent("profiles.json")

        // Automatically migrate saved profiles from old UniVPNClient location
        if !FileManager.default.fileExists(atPath: targetURL.path),
           FileManager.default.fileExists(atPath: legacyURL.path) {
            try? FileManager.default.copyItem(at: legacyURL, to: targetURL)
            chmod(targetURL.path, 0o600)
        }

        self.fileURL = targetURL
        load()
    }

    public func load() {
        if let data = try? Data(contentsOf: fileURL),
           let decoded = try? JSONDecoder().decode([UniVPNProfile].self, from: data),
           !decoded.isEmpty {
            profiles = decoded
        } else {
            profiles = [UniVPNProfile()]
        }
    }

    public func save() {
        let sanitized = profiles.map { p -> UniVPNProfile in
            var copy = p
            if !copy.rememberPassword {
                copy.password = ""
            }
            return copy
        }
        guard let data = try? JSONEncoder().encode(sanitized) else { return }
        try? data.write(to: fileURL, options: [.atomic])
        chmod(fileURL.path, 0o600)
    }

    public func upsert(_ profile: UniVPNProfile) {
        if let idx = profiles.firstIndex(where: { $0.id == profile.id }) {
            profiles[idx] = profile
        } else {
            profiles.append(profile)
        }
        save()
    }

    public func delete(id: UUID) {
        profiles.removeAll { $0.id == id }
        if profiles.isEmpty {
            profiles.append(UniVPNProfile())
        }
        save()
    }
}
