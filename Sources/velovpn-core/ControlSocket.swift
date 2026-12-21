import Foundation
import Darwin
import VeloVPNProtocol

public final class ControlSocket {
    private let lock = NSLock()
    private var fd: Int32 = -1
    private let encoder = JSONEncoder()
    private let decoder = JSONDecoder()

    public var onDisconnectCommand: (() -> Void)?

    public init() {}

    public func connect(path: String) throws {
        let sock = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard sock >= 0 else {
            throw NSError(domain: "ControlSocket", code: Int(errno), userInfo: [
                NSLocalizedDescriptionKey: "创建控制套接字失败: \(String(cString: strerror(errno)))"
            ])
        }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(path.utf8)
        let maxLen = MemoryLayout.size(ofValue: addr.sun_path) - 1
        guard pathBytes.count <= maxLen else {
            Darwin.close(sock)
            throw NSError(domain: "ControlSocket", code: Int(ENAMETOOLONG), userInfo: [
                NSLocalizedDescriptionKey: "Unix Socket 路径过长"
            ])
        }
        withUnsafeMutableBytes(of: &addr.sun_path) { ptr in
            for i in 0..<pathBytes.count {
                ptr[i] = pathBytes[i]
            }
        }

        let res = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(sock, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard res == 0 else {
            let err = errno
            Darwin.close(sock)
            throw NSError(domain: "ControlSocket", code: Int(err), userInfo: [
                NSLocalizedDescriptionKey: "连接 UI 控制套接字失败: \(String(cString: strerror(err)))"
            ])
        }

        lock.lock()
        fd = sock
        lock.unlock()

        startReadLoop()
    }

    public func send(_ event: IPCEvent) {
        guard var data = try? encoder.encode(event) else { return }
        data.append(0x0A) // newline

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
        } else {
            // Fallback to stdout when no control socket is specified
            FileHandle.standardOutput.write(data)
        }
        lock.unlock()
    }

    private func startReadLoop() {
        DispatchQueue.global(qos: .utility).async { [weak self] in
            guard let self = self else { return }
            var buf = [UInt8](repeating: 0, count: 4096)
            var pending = Data()
            while true {
                self.lock.lock()
                let currentFD = self.fd
                self.lock.unlock()
                if currentFD < 0 { break }

                let n = Darwin.read(currentFD, &buf, buf.count)
                if n <= 0 {
                    if n < 0 && errno == EINTR { continue }
                    // Socket EOF / peer closed => trigger clean disconnect
                    self.onDisconnectCommand?()
                    break
                }
                pending.append(contentsOf: buf[0..<n])
                while let nlIndex = pending.firstIndex(of: 0x0A) {
                    let line = pending.subdata(in: pending.startIndex..<nlIndex)
                    pending.removeSubrange(pending.startIndex...nlIndex)
                    if let cmd = try? self.decoder.decode(IPCCommand.self, from: line), cmd.cmd == "disconnect" {
                        self.onDisconnectCommand?()
                        return
                    }
                }
            }
        }
    }

    public func close() {
        lock.lock()
        let currentFD = fd
        fd = -1
        lock.unlock()
        if currentFD >= 0 {
            Darwin.close(currentFD)
        }
    }

    deinit {
        close()
    }
}
