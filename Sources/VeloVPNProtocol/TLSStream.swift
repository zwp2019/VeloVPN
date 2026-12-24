import Foundation
import Darwin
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

/// High-performance POSIX TCP + SecureTransport TLS stream.
/// Eliminates per-frame NWConnection dispatch hops, semaphores, and `.contentProcessed` callbacks
/// while preserving strict 1-frame-per-TLS-record boundaries required by Legacy Huawei SVN gateways.
public final class TLSStream {
    private static let socketBufferSize: Int32 = 512 * 1024
    private static let readBufferCapacity = 131_072
    private static let readCompactThreshold = 65_536

    private let host: String
    private let port: UInt16
    private let serverName: String?
    private let allowInsecureTLS: Bool
    private let allowLegacyTLS: Bool
    private let expectedCertFingerprint: String?
    private let label: String

    private let stateLock = NSLock()
    private let writeLock = NSLock()
    private let sslLock = NSLock()

    private var sockFD: Int32 = -1
    private var wakeupReadFD: Int32 = -1
    private var wakeupWriteFD: Int32 = -1
    private var sslContext: SSLContext?
    private var sockPDBox: UnsafeMutablePointer<Int32>?

    private var readBytes: [UInt8]
    private var readOffset: Int = 0
    private var readEnd: Int = 0

    private var isClosed = false
    public private(set) var peerCertFingerprint: String = ""

    public init(
        host: String,
        port: UInt16,
        serverName: String? = nil,
        allowInsecureTLS: Bool,
        allowLegacyTLS: Bool,
        expectedCertFingerprint: String? = nil,
        label: String = "tls"
    ) throws {
        let trimmed = host.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, port > 0 else {
            throw TLSStreamError.invalidEndpoint
        }
        self.host = trimmed
        self.port = port
        self.serverName = serverName?.trimmingCharacters(in: .whitespacesAndNewlines)
        self.allowInsecureTLS = allowInsecureTLS
        self.allowLegacyTLS = allowLegacyTLS
        self.expectedCertFingerprint = expectedCertFingerprint
        self.label = label
        self.readBytes = [UInt8](repeating: 0, count: Self.readBufferCapacity)

        var fds: [Int32] = [-1, -1]
        if Darwin.pipe(&fds) == 0 {
            wakeupReadFD = fds[0]
            wakeupWriteFD = fds[1]
            _ = fcntl(wakeupReadFD, F_SETFL, fcntl(wakeupReadFD, F_GETFL, 0) | O_NONBLOCK)
            _ = fcntl(wakeupWriteFD, F_SETFL, fcntl(wakeupWriteFD, F_GETFL, 0) | O_NONBLOCK)
        }
    }

    public func connect(timeout: TimeInterval = 15) throws {
        let deadline = Date().addingTimeInterval(timeout)
        let fd = try openNonBlockingTCPSocket(deadline: deadline)

        stateLock.lock()
        if isClosed {
            stateLock.unlock()
            Darwin.close(fd)
            throw TLSStreamError.connectionClosed
        }
        sockFD = fd
        stateLock.unlock()

        let box = UnsafeMutablePointer<Int32>.allocate(capacity: 1)
        box.pointee = fd
        sockPDBox = box

        guard let ctx = SSLCreateContext(nil, .clientSide, .streamType) else {
            throw TLSStreamError.networkError("无法创建 TLS 上下文")
        }

        let ioStatus = SSLSetIOFuncs(ctx, Self.tlsReadCallback, Self.tlsWriteCallback)
        guard ioStatus == noErr else {
            throw TLSStreamError.networkError("SSLSetIOFuncs 失败 (\(ioStatus))")
        }
        SSLSetConnection(ctx, box)
        SSLSetProtocolVersionMin(ctx, allowLegacyTLS ? .tlsProtocol1 : .tlsProtocol12)
        SSLSetSessionOption(ctx, .breakOnServerAuth, true)

        if let sni = serverName, !sni.isEmpty, !DNSResolver.isIPLiteral(sni) {
            SSLSetPeerDomainName(ctx, sni, sni.utf8.count)
        }

        // Enable TLS session resumption across probe/auth/tunnel connections to the same gateway
        let peerID = "\(host):\(port):\(serverName ?? "")"
        let peerIDBytes = Array(peerID.utf8)
        peerIDBytes.withUnsafeBytes { raw in
            if let base = raw.baseAddress {
                SSLSetPeerID(ctx, base, raw.count)
            }
        }

        sslLock.lock()
        self.sslContext = ctx
        sslLock.unlock()

        // Run non-blocking TLS handshake
        while true {
            checkClosed()
            sslLock.lock()
            let st = SSLHandshake(ctx)
            sslLock.unlock()

            if st == noErr {
                break
            } else if st == errSSLPeerAuthCompleted {
                try verifyPeerTrust(ctx: ctx)
                continue
            } else if st == errSSLWouldBlock {
                let remaining = deadline.timeIntervalSinceNow
                if remaining <= 0 {
                    throw TLSStreamError.connectTimeout
                }
                let ok = waitForIO(events: Int16(POLLIN | POLLOUT), timeoutMs: max(1, Int32(remaining * 1000)))
                if !ok {
                    checkClosed()
                    throw TLSStreamError.connectTimeout
                }
            } else {
                throw TLSStreamError.networkError("TLS 握手失败 (OSStatus \(st))")
            }
        }
    }

    private func verifyPeerTrust(ctx: SSLContext) throws {
        var trustRef: SecTrust?
        let st = SSLCopyPeerTrust(ctx, &trustRef)
        guard st == noErr, let trust = trustRef else {
            throw TLSStreamError.certificateRejected("无法获取服务器证书")
        }

        let fingerprint = Self.computeLeafFingerprint(trust: trust)
        stateLock.lock()
        self.peerCertFingerprint = fingerprint
        stateLock.unlock()

        // Always enforce leaf cert pinning on secondary Data/Tunnel channels
        if let expected = expectedCertFingerprint, !expected.isEmpty {
            if fingerprint.isEmpty || fingerprint != expected {
                throw TLSStreamError.certificateRejected("数据通道与控制通道证书指纹不一致 (pin mismatch)")
            }
        }

        if allowInsecureTLS {
            return
        }

        var cfError: CFError?
        if !SecTrustEvaluateWithError(trust, &cfError) {
            let reason = (cfError as Error?)?.localizedDescription ?? "不受信任的证书"
            throw TLSStreamError.certificateRejected("\(reason)（如为自签名企业/校园网关证书，请在高级设置中勾选“允许自签名网关证书”）")
        }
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

    private func openNonBlockingTCPSocket(deadline: Date) throws -> Int32 {
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_STREAM
        hints.ai_protocol = IPPROTO_TCP

        var res: UnsafeMutablePointer<addrinfo>?
        let gaiStatus = getaddrinfo(host, String(port), &hints, &res)
        guard gaiStatus == 0, let first = res else {
            throw TLSStreamError.networkError("解析地址失败: \(String(cString: gai_strerror(gaiStatus)))")
        }
        defer { freeaddrinfo(res) }

        var lastError: Error = TLSStreamError.connectTimeout
        var cursor: UnsafeMutablePointer<addrinfo>? = first

        while let info = cursor {
            cursor = info.pointee.ai_next
            let fd = Darwin.socket(info.pointee.ai_family, info.pointee.ai_socktype, info.pointee.ai_protocol)
            guard fd >= 0 else {
                lastError = TLSStreamError.networkError(String(cString: strerror(errno)))
                continue
            }

            // Disable Nagle, enlarge buffers, keep socket alive, avoid SIGPIPE
            var one: Int32 = 1
            setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, socklen_t(MemoryLayout<Int32>.size))
            setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, socklen_t(MemoryLayout<Int32>.size))
            setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
            var bufSize = Self.socketBufferSize
            setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &bufSize, socklen_t(MemoryLayout<Int32>.size))
            setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &bufSize, socklen_t(MemoryLayout<Int32>.size))

            let flags = fcntl(fd, F_GETFL, 0)
            _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)

            let cr = Darwin.connect(fd, info.pointee.ai_addr, info.pointee.ai_addrlen)
            if cr == 0 {
                return fd
            }
            if errno == EINPROGRESS {
                let remaining = deadline.timeIntervalSinceNow
                if remaining <= 0 {
                    Darwin.close(fd)
                    throw TLSStreamError.connectTimeout
                }
                var pfd = [
                    pollfd(fd: fd, events: Int16(POLLOUT), revents: 0),
                    pollfd(fd: wakeupReadFD, events: Int16(POLLIN), revents: 0)
                ]
                let n = Darwin.poll(&pfd, nfds_t(wakeupReadFD >= 0 ? 2 : 1), max(1, Int32(remaining * 1000)))
                if n > 0 && (pfd[0].revents & Int16(POLLOUT | POLLERR | POLLHUP)) != 0 {
                    var soErr: Int32 = 0
                    var len = socklen_t(MemoryLayout<Int32>.size)
                    getsockopt(fd, SOL_SOCKET, SO_ERROR, &soErr, &len)
                    if soErr == 0 {
                        return fd
                    }
                    lastError = TLSStreamError.networkError(String(cString: strerror(soErr)))
                } else if n == 0 {
                    lastError = TLSStreamError.connectTimeout
                } else {
                    lastError = TLSStreamError.connectionClosed
                }
            } else {
                lastError = TLSStreamError.networkError(String(cString: strerror(errno)))
            }
            Darwin.close(fd)
        }

        throw lastError
    }

    private func waitForIO(events: Int16, timeoutMs: Int32) -> Bool {
        stateLock.lock()
        let closed = isClosed
        let sfd = sockFD
        let wfd = wakeupReadFD
        stateLock.unlock()
        if closed || sfd < 0 { return false }

        var pfds = [
            pollfd(fd: sfd, events: events, revents: 0),
            pollfd(fd: wfd, events: Int16(POLLIN), revents: 0)
        ]
        let nfds: nfds_t = wfd >= 0 ? 2 : 1
        while true {
            let rc = Darwin.poll(&pfds, nfds, timeoutMs)
            if rc < 0 {
                if errno == EINTR { continue }
                return false
            }
            if rc == 0 {
                return false
            }
            if wfd >= 0 && (pfds[1].revents & Int16(POLLIN)) != 0 {
                return false
            }
            if (pfds[0].revents & (events | Int16(POLLERR | POLLHUP | POLLNVAL))) != 0 {
                return true
            }
            return false
        }
    }

    private func checkClosed() {
        // lightweight helper used after poll failure
    }

    private var closedFlag: Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return isClosed
    }

    /// Direct, synchronous, strictly 1-frame-per-TLS-record write on the caller thread.
    /// Zero DispatchQueue hops, zero semaphores, zero `.contentProcessed` callbacks.
    public func send(_ data: Data) throws {
        if data.isEmpty { return }

        writeLock.lock()
        defer { writeLock.unlock() }

        let total = data.count
        var sent = 0
        var flushing = false

        try data.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return }
            while sent < total || flushing {
                if closedFlag {
                    throw TLSStreamError.connectionClosed
                }
                sslLock.lock()
                guard let ctx = sslContext else {
                    sslLock.unlock()
                    throw TLSStreamError.connectionClosed
                }
                var processed = 0
                let st: OSStatus
                if flushing {
                    st = SSLWrite(ctx, nil, 0, &processed)
                } else {
                    st = SSLWrite(ctx, base.advanced(by: sent), total - sent, &processed)
                }
                sslLock.unlock()

                if processed > 0 {
                    sent += processed
                }

                if st == noErr {
                    flushing = false
                } else if st == errSSLWouldBlock {
                    // Record is buffered inside SecureTransport; flush it with (nil, 0) once socket is writable.
                    flushing = true
                    if !waitForIO(events: Int16(POLLOUT), timeoutMs: 10_000) {
                        if closedFlag {
                            throw TLSStreamError.connectionClosed
                        }
                        throw TLSStreamError.connectTimeout
                    }
                } else if st == errSSLClosedGraceful || st == errSSLClosedAbort {
                    throw TLSStreamError.connectionClosed
                } else {
                    throw TLSStreamError.networkError("SSLWrite 失败 (OSStatus \(st))")
                }
            }
        }
    }

    private func compactReadBufferIfNeeded() {
        if readOffset == readEnd {
            readOffset = 0
            readEnd = 0
        } else if readOffset >= Self.readCompactThreshold {
            let remaining = readEnd - readOffset
            readBytes.withUnsafeMutableBytes { raw in
                guard let base = raw.baseAddress else { return }
                memmove(base, base.advanced(by: readOffset), remaining)
            }
            readOffset = 0
            readEnd = remaining
        }
    }

    private func ensureAvailable(_ count: Int, deadline: Date?) throws {
        while (readEnd - readOffset) < count {
            if closedFlag {
                throw TLSStreamError.connectionClosed
            }
            compactReadBufferIfNeeded()

            // Grow buffer if a single frame exceeds current capacity
            if readEnd + 4096 > readBytes.count {
                let avail = readEnd - readOffset
                if readOffset > 0 {
                    readBytes.withUnsafeMutableBytes { raw in
                        guard let base = raw.baseAddress else { return }
                        memmove(base, base.advanced(by: readOffset), avail)
                    }
                    readOffset = 0
                    readEnd = avail
                }
                if readEnd + 4096 > readBytes.count {
                    readBytes.append(contentsOf: repeatElement(0, count: max(65_536, count - avail)))
                }
            }

            sslLock.lock()
            guard let ctx = sslContext else {
                sslLock.unlock()
                throw TLSStreamError.connectionClosed
            }
            var processed = 0
            let space = readBytes.count - readEnd
            let st = readBytes.withUnsafeMutableBytes { raw -> OSStatus in
                guard let base = raw.baseAddress else { return OSStatus(errSSLInternal) }
                return SSLRead(ctx, base.advanced(by: readEnd), space, &processed)
            }
            sslLock.unlock()

            if processed > 0 {
                readEnd += processed
            }

            if st == noErr {
                continue
            } else if st == errSSLWouldBlock {
                if (readEnd - readOffset) >= count {
                    return
                }
                let timeoutMs: Int32
                if let deadline = deadline {
                    let remaining = deadline.timeIntervalSinceNow
                    if remaining <= 0 {
                        throw TLSStreamError.connectTimeout
                    }
                    timeoutMs = max(1, Int32(remaining * 1000))
                } else {
                    timeoutMs = -1
                }
                if !waitForIO(events: Int16(POLLIN), timeoutMs: timeoutMs) {
                    if closedFlag {
                        throw TLSStreamError.connectionClosed
                    }
                    if deadline != nil && deadline!.timeIntervalSinceNow <= 0 {
                        throw TLSStreamError.connectTimeout
                    }
                    throw TLSStreamError.connectionClosed
                }
            } else if st == errSSLClosedGraceful || st == errSSLClosedAbort {
                if (readEnd - readOffset) >= count {
                    return
                }
                throw TLSStreamError.connectionClosed
            } else {
                throw TLSStreamError.networkError("SSLRead 失败 (OSStatus \(st))")
            }
        }
    }

    public func readExact(_ count: Int, timeout: TimeInterval? = nil) throws -> Data {
        if count == 0 { return Data() }
        let deadline = timeout.map { Date().addingTimeInterval($0) }
        try ensureAvailable(count, deadline: deadline)

        let result = Data(readBytes[readOffset..<(readOffset + count)])
        readOffset += count
        compactReadBufferIfNeeded()
        return result
    }

    /// Reads raw bytes until EOF, maxBytes, timeout, or a complete Legacy binary auth response.
    public func readAllUntilClose(maxBytes: Int = 65536, timeout: TimeInterval = 15) throws -> Data {
        let deadline = Date().addingTimeInterval(timeout)
        while (readEnd - readOffset) < maxBytes {
            let avail = readEnd - readOffset
            if avail >= 8 {
                let b0 = readBytes[readOffset]
                let b1 = readBytes[readOffset + 1]
                let b2 = readBytes[readOffset + 2]
                let b3 = readBytes[readOffset + 3]
                let magic = (UInt32(b0) << 24) | (UInt32(b1) << 16) | (UInt32(b2) << 8) | UInt32(b3)
                if magic == WireCodec.legacyAuthMagic {
                    let s = (UInt32(readBytes[readOffset + 4]) << 24)
                        | (UInt32(readBytes[readOffset + 5]) << 16)
                        | (UInt32(readBytes[readOffset + 6]) << 8)
                        | UInt32(readBytes[readOffset + 7])
                    let status = Int32(bitPattern: s)
                    if status < 0 || avail >= 48 {
                        break
                    }
                }
            }
            if closedFlag { break }
            let remaining = deadline.timeIntervalSinceNow
            if remaining <= 0 {
                if (readEnd - readOffset) > 0 { break }
                throw TLSStreamError.connectTimeout
            }

            sslLock.lock()
            guard let ctx = sslContext else {
                sslLock.unlock()
                break
            }
            var processed = 0
            let space = min(readBytes.count - readEnd, 16_384)
            let st = readBytes.withUnsafeMutableBytes { raw -> OSStatus in
                guard let base = raw.baseAddress else { return OSStatus(errSSLInternal) }
                return SSLRead(ctx, base.advanced(by: readEnd), space, &processed)
            }
            sslLock.unlock()

            if processed > 0 {
                readEnd += processed
            }

            if st == errSSLWouldBlock {
                if !waitForIO(events: Int16(POLLIN), timeoutMs: max(1, Int32(remaining * 1000))) {
                    break
                }
            } else if st != noErr {
                break
            }
        }
        let result = Data(readBytes[readOffset..<readEnd])
        readOffset = 0
        readEnd = 0
        return result
    }

    public func readFrame(timeout: TimeInterval? = nil) throws -> WireFrame {
        let deadline = timeout.map { Date().addingTimeInterval($0) }
        try ensureAvailable(4, deadline: deadline)
        let o = readOffset
        let m0 = readBytes[o]
        let m1 = readBytes[o + 1]
        let m2 = readBytes[o + 2]
        let m3 = readBytes[o + 3]

        if m0 == WireCodec.v1Magic[0] && m1 == WireCodec.v1Magic[1]
            && m2 == WireCodec.v1Magic[2] && m3 == WireCodec.v1Magic[3] {
            try ensureAvailable(WireCodec.v1HeaderSize, deadline: deadline)
            let base = readOffset
            let version = readBytes[base + 4]
            guard version == WireCodec.v1Version else {
                throw WireCodecError.invalidVersion(version)
            }
            let cmd = readBytes[base + 5]
            let payloadLen = Int((UInt16(readBytes[base + 6]) << 8) | UInt16(readBytes[base + 7]))
            let frameLen = WireCodec.v1HeaderSize + payloadLen
            try ensureAvailable(frameLen, deadline: deadline)
            let start = readOffset + WireCodec.v1HeaderSize
            let payload = payloadLen == 0 ? Data() : Data(readBytes[start..<(start + payloadLen)])
            readOffset += frameLen
            compactReadBufferIfNeeded()
            return .v1(cmd: cmd, payload: payload)
        } else if m0 == WireCodec.legacyMagic1[0] && m1 == WireCodec.legacyMagic1[1]
                    && m2 == WireCodec.legacyMagic1[2] && m3 == WireCodec.legacyMagic1[3] {
            try ensureAvailable(WireCodec.legacyHeaderSize, deadline: deadline)
            let base = readOffset
            let s0 = readBytes[base + 4]
            let s1 = readBytes[base + 5]
            let s2 = readBytes[base + 6]
            let s3 = readBytes[base + 7]
            guard s0 == WireCodec.v1Magic[0] && s1 == WireCodec.v1Magic[1]
                    && s2 == WireCodec.v1Magic[2] && s3 == WireCodec.v1Magic[3] else {
                throw WireCodecError.invalidMagic([s0, s1, s2, s3])
            }
            let sessionID = (UInt32(readBytes[base + 8]) << 24)
                | (UInt32(readBytes[base + 9]) << 16)
                | (UInt32(readBytes[base + 10]) << 8)
                | UInt32(readBytes[base + 11])
            let cmd = (UInt16(readBytes[base + 12]) << 8) | UInt16(readBytes[base + 13])
            let beLen = Int((UInt16(readBytes[base + 14]) << 8) | UInt16(readBytes[base + 15]))
            let leLen = Int(UInt16(readBytes[base + 14]) | (UInt16(readBytes[base + 15]) << 8))
            let payloadLen = (beLen > WireCodec.legacyLenSanityLimit && leLen <= WireCodec.legacyLenSanityLimit) ? leLen : beLen
            let frameLen = WireCodec.legacyHeaderSize + payloadLen
            try ensureAvailable(frameLen, deadline: deadline)
            let start = readOffset + WireCodec.legacyHeaderSize
            let payload = payloadLen == 0 ? Data() : Data(readBytes[start..<(start + payloadLen)])
            readOffset += frameLen
            compactReadBufferIfNeeded()
            return .legacy(sessionID: sessionID, cmd: cmd, payload: payload)
        } else {
            throw WireCodecError.invalidMagic([m0, m1, m2, m3])
        }
    }

    public func close() {
        stateLock.lock()
        if isClosed {
            stateLock.unlock()
            return
        }
        isClosed = true
        let sfd = sockFD
        let wfd = wakeupWriteFD
        stateLock.unlock()

        // Wake any blocked poll() immediately
        if wfd >= 0 {
            var byte: UInt8 = 1
            _ = Darwin.write(wfd, &byte, 1)
        }
        if sfd >= 0 {
            Darwin.shutdown(sfd, SHUT_RDWR)
        }

        // Wait for any in-flight SSLRead/SSLWrite to exit, then close TLS context cleanly
        writeLock.lock()
        sslLock.lock()
        if let ctx = sslContext {
            _ = SSLClose(ctx)
            sslContext = nil
        }
        sslLock.unlock()
        writeLock.unlock()
    }

    deinit {
        close()
        if sockFD >= 0 {
            Darwin.close(sockFD)
            sockFD = -1
        }
        if wakeupReadFD >= 0 {
            Darwin.close(wakeupReadFD)
            wakeupReadFD = -1
        }
        if wakeupWriteFD >= 0 {
            Darwin.close(wakeupWriteFD)
            wakeupWriteFD = -1
        }
        if let box = sockPDBox {
            box.deallocate()
            sockPDBox = nil
        }
    }

    // MARK: - SecureTransport Non-Blocking POSIX I/O Callbacks

    private static let tlsReadCallback: SSLReadFunc = { connection, data, dataLength in
        let fd = connection.assumingMemoryBound(to: Int32.self).pointee
        let requested = dataLength.pointee
        var total = 0
        while total < requested {
            let n = Darwin.read(fd, data.advanced(by: total), requested - total)
            if n > 0 {
                total += n
            } else if n == 0 {
                dataLength.pointee = total
                return total > 0 ? noErr : OSStatus(errSSLClosedGraceful)
            } else {
                if errno == EINTR { continue }
                dataLength.pointee = total
                return (errno == EAGAIN || errno == EWOULDBLOCK)
                    ? OSStatus(errSSLWouldBlock)
                    : OSStatus(errSSLClosedAbort)
            }
        }
        dataLength.pointee = total
        return noErr
    }

    private static let tlsWriteCallback: SSLWriteFunc = { connection, data, dataLength in
        let fd = connection.assumingMemoryBound(to: Int32.self).pointee
        let requested = dataLength.pointee
        var total = 0
        while total < requested {
            let n = Darwin.write(fd, data.advanced(by: total), requested - total)
            if n > 0 {
                total += n
            } else if n == 0 {
                dataLength.pointee = total
                return OSStatus(errSSLClosedGraceful)
            } else {
                if errno == EINTR { continue }
                dataLength.pointee = total
                return (errno == EAGAIN || errno == EWOULDBLOCK)
                    ? OSStatus(errSSLWouldBlock)
                    : OSStatus(errSSLClosedAbort)
            }
        }
        dataLength.pointee = total
        return noErr
    }
}
