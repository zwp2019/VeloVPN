import Foundation
import Network
import Security
import CryptoKit

public enum TLSStreamError: LocalizedError {
    case connectTimeout
    case connectionClosed
    case invalidEndpoint
    case certificateRejected(String)
    case networkError(String)

    public var errorDescription: String? {
        switch self {
        case .connectTimeout:
            return "连接网关超时"
        case .connectionClosed:
            return "TLS 连接已关闭"
        case .invalidEndpoint:
            return "网关地址或端口无效"
        case .certificateRejected(let detail):
            return "网关 TLS 证书校验失败: \(detail)"
        case .networkError(let detail):
            return "网络错误: \(detail)"
        }
    }
}

private final class VerifyCallbackBox {
    var handler: ((sec_trust_t, sec_protocol_verify_complete_t) -> Void)?
}

public final class TLSStream {
    private let connection: NWConnection
    private let ioQueue: DispatchQueue
    private let sendQueue: DispatchQueue
    private let stateLock = NSLock()
    private let verifyBox = VerifyCallbackBox()

    private var readBuffer = Data()
    private var isClosed = false
    private var connectError: Error?
    private var lastWaitingReason: String?
    private var certError: String?
    public private(set) var peerCertFingerprint: String = ""

    private let allowInsecureTLS: Bool
    private let expectedCertFingerprint: String?
    private let label: String

    public init(
        host: String,
        port: UInt16,
        serverName: String? = nil,
        allowInsecureTLS: Bool,
        allowLegacyTLS: Bool,
        expectedCertFingerprint: String? = nil,
        label: String = "tls"
    ) throws {
        guard !host.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              let nwPort = NWEndpoint.Port(rawValue: port) else {
            throw TLSStreamError.invalidEndpoint
        }

        self.allowInsecureTLS = allowInsecureTLS
        self.expectedCertFingerprint = expectedCertFingerprint
        self.label = label
        self.ioQueue = DispatchQueue(label: "com.univpn.stream.\(label).io")
        self.sendQueue = DispatchQueue(label: "com.univpn.stream.\(label).send")

        let tlsOptions = NWProtocolTLS.Options()
        let secOptions = tlsOptions.securityProtocolOptions
        if allowLegacyTLS {
            sec_protocol_options_set_min_tls_protocol_version(secOptions, .TLSv10)
        } else {
            sec_protocol_options_set_min_tls_protocol_version(secOptions, .TLSv12)
        }
        if let sni = serverName?.trimmingCharacters(in: .whitespacesAndNewlines),
           !sni.isEmpty,
           !DNSResolver.isIPLiteral(sni) {
            sec_protocol_options_set_tls_server_name(secOptions, sni)
        }

        // Register verify block BEFORE constructing NWParameters/NWConnection so TLS options snapshot includes it
        let box = self.verifyBox
        sec_protocol_options_set_verify_block(secOptions, { _, secTrust, complete in
            if let verifier = box.handler {
                verifier(secTrust, complete)
            } else {
                complete(false)
            }
        }, ioQueue)

        let tcpOptions = NWProtocolTCP.Options()
        tcpOptions.noDelay = true
        tcpOptions.connectionTimeout = 15

        let parameters = NWParameters(tls: tlsOptions, tcp: tcpOptions)
        parameters.prohibitExpensivePaths = false
        parameters.prohibitConstrainedPaths = false

        let endpoint = NWEndpoint.hostPort(
            host: NWEndpoint.Host(host.trimmingCharacters(in: .whitespacesAndNewlines)),
            port: nwPort
        )
        self.connection = NWConnection(to: endpoint, using: parameters)

        box.handler = { [weak self] secTrust, complete in
            guard let self = self else {
                complete(false)
                return
            }
            let trust = sec_trust_copy_ref(secTrust).takeRetainedValue()
            let fingerprint = Self.computeLeafFingerprint(trust: trust)
            self.stateLock.lock()
            self.peerCertFingerprint = fingerprint
            self.stateLock.unlock()

            // Always enforce leaf cert pinning on secondary Data channel
            if let expected = self.expectedCertFingerprint, !expected.isEmpty {
                if fingerprint.isEmpty || fingerprint != expected {
                    self.recordCertError("数据通道与控制通道证书指纹不一致 (pin mismatch)")
                    complete(false)
                    return
                }
            }

            if self.allowInsecureTLS {
                complete(true)
                return
            }

            var cfError: CFError?
            let trusted = SecTrustEvaluateWithError(trust, &cfError)
            if trusted {
                complete(true)
            } else {
                let reason = (cfError as Error?)?.localizedDescription ?? "不受信任的证书"
                self.recordCertError("\(reason)（如为自签名企业/校园网关证书，请在高级设置中勾选“允许自签名网关证书”）")
                complete(false)
            }
        }
    }

    private func recordCertError(_ message: String) {
        stateLock.lock()
        certError = message
        stateLock.unlock()
    }

    private static func computeLeafFingerprint(trust: SecTrust) -> String {
        guard let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate],
              let leaf = chain.first else {
            return ""
        }
        let der = SecCertificateCopyData(leaf) as Data
        let digest = SHA256.hash(data: der)
        return digest.map { String(format: "%02x", $0) }.joined(separator: ":")
    }

    public func connect(timeout: TimeInterval = 15) throws {
        let semaphore = DispatchSemaphore(value: 0)
        var finished = false
        var localError: Error?

        connection.stateUpdateHandler = { [weak self] state in
            guard let self = self else { return }
            switch state {
            case .ready:
                self.stateLock.lock()
                if !finished {
                    finished = true
                    self.stateLock.unlock()
                    semaphore.signal()
                } else {
                    self.stateLock.unlock()
                }
            case .waiting(let err):
                self.stateLock.lock()
                self.lastWaitingReason = err.localizedDescription
                let certErr = self.certError
                let isCertOrHardFail: Bool
                if certErr != nil {
                    isCertOrHardFail = true
                } else if case .posix(let code) = err, code == .EPERM || code == .ECONNREFUSED {
                    isCertOrHardFail = true
                } else {
                    isCertOrHardFail = false
                }
                if isCertOrHardFail && !finished {
                    finished = true
                    if let certErr = certErr {
                        localError = TLSStreamError.certificateRejected(certErr)
                    } else {
                        localError = TLSStreamError.networkError(err.localizedDescription)
                    }
                    self.stateLock.unlock()
                    semaphore.signal()
                } else {
                    self.stateLock.unlock()
                }
            case .failed(let err):
                self.stateLock.lock()
                let certErr = self.certError
                let errToReport: Error
                if let certErr = certErr {
                    errToReport = TLSStreamError.certificateRejected(certErr)
                } else {
                    errToReport = TLSStreamError.networkError(err.localizedDescription)
                }
                self.connectError = errToReport
                if !finished {
                    finished = true
                    localError = errToReport
                    self.stateLock.unlock()
                    semaphore.signal()
                } else {
                    self.stateLock.unlock()
                }
            case .cancelled:
                self.stateLock.lock()
                if !finished {
                    finished = true
                    localError = TLSStreamError.connectionClosed
                    self.stateLock.unlock()
                    semaphore.signal()
                } else {
                    self.stateLock.unlock()
                }
            default:
                break
            }
        }

        connection.start(queue: ioQueue)
        let waitResult = semaphore.wait(timeout: .now() + timeout)
        if waitResult == .timedOut {
            stateLock.lock()
            let waitReason = lastWaitingReason
            let certErr = certError
            stateLock.unlock()
            close()
            if let certErr = certErr {
                throw TLSStreamError.certificateRejected(certErr)
            }
            if let waitReason = waitReason, !waitReason.isEmpty {
                throw TLSStreamError.networkError("连接超时 (\(waitReason))")
            }
            throw TLSStreamError.connectTimeout
        }
        if let err = localError {
            close()
            throw err
        }
    }

    /// Thread-safe serialized write so data packets and keepalives never interleave.
    public func send(_ data: Data) throws {
        var sendError: Error?
        let sem = DispatchSemaphore(value: 0)
        sendQueue.async { [weak self] in
            guard let self = self else {
                sendError = TLSStreamError.connectionClosed
                sem.signal()
                return
            }
            self.stateLock.lock()
            let closed = self.isClosed
            self.stateLock.unlock()
            if closed {
                sendError = TLSStreamError.connectionClosed
                sem.signal()
                return
            }
            self.connection.send(content: data, completion: .contentProcessed { err in
                if let err = err {
                    sendError = TLSStreamError.networkError(err.localizedDescription)
                }
                sem.signal()
            })
        }
        sem.wait()
        if let err = sendError {
            throw err
        }
    }

    public func readExact(_ count: Int, timeout: TimeInterval? = nil) throws -> Data {
        if count == 0 { return Data() }
        let deadline = timeout.map { Date().addingTimeInterval($0) }

        while readBuffer.count < count {
            stateLock.lock()
            let closed = isClosed
            stateLock.unlock()
            if closed {
                throw TLSStreamError.connectionClosed
            }

            let sem = DispatchSemaphore(value: 0)
            var chunk: Data?
            var recvErr: NWError?
            var isEOF = false

            connection.receive(minimumIncompleteLength: 1, maximumLength: 65536) { data, _, isComplete, error in
                chunk = data
                isEOF = isComplete
                recvErr = error
                sem.signal()
            }

            if let deadline = deadline {
                let remaining = deadline.timeIntervalSinceNow
                if remaining <= 0 {
                    throw TLSStreamError.connectTimeout
                }
                if sem.wait(timeout: .now() + remaining) == .timedOut {
                    throw TLSStreamError.connectTimeout
                }
            } else {
                sem.wait()
            }

            if let data = chunk, !data.isEmpty {
                readBuffer.append(data)
            }
            if let err = recvErr {
                throw TLSStreamError.networkError(err.localizedDescription)
            }
            if isEOF && readBuffer.count < count {
                throw TLSStreamError.connectionClosed
            }
        }

        let result = Data(readBuffer.prefix(count))
        readBuffer.removeFirst(count)
        return result
    }

    /// Reads raw bytes until EOF, maxBytes, timeout, or a complete Legacy binary auth response.
    public func readAllUntilClose(maxBytes: Int = 65536, timeout: TimeInterval = 15) throws -> Data {
        let deadline = Date().addingTimeInterval(timeout)
        while readBuffer.count < maxBytes {
            // Short-circuit as soon as a complete Legacy binary auth response is buffered
            if readBuffer.count >= 8 && WireCodec.readUInt32BE(readBuffer, at: 0) == WireCodec.legacyAuthMagic {
                let status = Int32(bitPattern: WireCodec.readUInt32BE(readBuffer, at: 4))
                if status < 0 || readBuffer.count >= 48 {
                    break
                }
            }

            stateLock.lock()
            let closed = isClosed
            stateLock.unlock()
            if closed { break }

            let remaining = deadline.timeIntervalSinceNow
            if remaining <= 0 {
                if !readBuffer.isEmpty { break }
                throw TLSStreamError.connectTimeout
            }

            let sem = DispatchSemaphore(value: 0)
            var chunk: Data?
            var recvErr: NWError?
            var isEOF = false

            connection.receive(minimumIncompleteLength: 1, maximumLength: 16384) { data, _, isComplete, error in
                chunk = data
                isEOF = isComplete
                recvErr = error
                sem.signal()
            }

            if sem.wait(timeout: .now() + remaining) == .timedOut {
                if !readBuffer.isEmpty { break }
                throw TLSStreamError.connectTimeout
            }
            if let data = chunk, !data.isEmpty {
                readBuffer.append(data)
            }
            if isEOF || recvErr != nil {
                break
            }
        }
        let result = readBuffer
        readBuffer.removeAll()
        return result
    }

    public func readFrame(timeout: TimeInterval? = nil) throws -> WireFrame {
        let magicData = try readExact(4, timeout: timeout)
        let magic = Array(magicData)
        if magic == WireCodec.v1Magic {
            let restHeader = try readExact(4, timeout: timeout)
            let version = restHeader[0]
            guard version == WireCodec.v1Version else {
                throw WireCodecError.invalidVersion(version)
            }
            let cmd = restHeader[1]
            let payloadLen = Int(WireCodec.readUInt16BE(restHeader, at: 2))
            let payload = try readExact(payloadLen, timeout: timeout)
            return .v1(cmd: cmd, payload: payload)
        } else if magic == WireCodec.legacyMagic1 {
            let restHeader = try readExact(12, timeout: timeout)
            let secondMagic = Array(restHeader.prefix(4))
            guard secondMagic == WireCodec.v1Magic else {
                throw WireCodecError.invalidMagic(secondMagic)
            }
            let sessionID = WireCodec.readUInt32BE(restHeader, at: 4)
            let cmd = WireCodec.readUInt16BE(restHeader, at: 8)
            let beLen = Int(WireCodec.readUInt16BE(restHeader, at: 10))
            let leLen = Int(UInt16(restHeader[10]) | (UInt16(restHeader[11]) << 8))
            let payloadLen = (beLen > WireCodec.legacyLenSanityLimit && leLen <= WireCodec.legacyLenSanityLimit) ? leLen : beLen
            let payload = try readExact(payloadLen, timeout: timeout)
            return .legacy(sessionID: sessionID, cmd: cmd, payload: payload)
        } else {
            throw WireCodecError.invalidMagic(magic)
        }
    }

    public func close() {
        stateLock.lock()
        if isClosed {
            stateLock.unlock()
            return
        }
        isClosed = true
        stateLock.unlock()
        connection.stateUpdateHandler = nil
        connection.cancel()
    }

    deinit {
        close()
    }
}
