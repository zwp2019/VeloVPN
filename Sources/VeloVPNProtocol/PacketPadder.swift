import Foundation

/// Pads IPv4 packets <= 40 bytes because Huawei SVN / UniVPN gateways drop them
/// (notably bare 40-byte TCP ACKs and small UDP/ICMP packets).
public enum PacketPadder {
    public static let gatewayMinLen = 40
    private static let protoTCP: UInt8 = 6
    private static let tcpACK: UInt8 = 0x10

    public static func pad(_ pkt: Data) -> Data {
        guard pkt.count >= 20 && pkt.count <= gatewayMinLen else { return pkt }
        let bytes = Array(pkt)
        guard (bytes[0] >> 4) == 4 else { return pkt }
        let ihl = Int(bytes[0] & 0x0F) * 4
        guard ihl >= 20 && bytes.count >= ihl else { return pkt }

        if bytes[9] == protoTCP, let paddedTCP = padTCP(bytes, ihl: ihl) {
            return Data(paddedTCP)
        }
        return Data(padIPOptions(bytes, ihl: ihl))
    }

    private static func padTCP(_ pkt: [UInt8], ihl: Int) -> [UInt8]? {
        guard ihl == 20 && pkt.count == 40 else { return nil }
        let tcpLen = pkt.count - ihl
        guard tcpLen >= 20 else { return nil }
        let doff = Int(pkt[ihl + 12] >> 4) * 4
        guard doff == 20 && tcpLen == doff else { return nil }
        // Only pad ACK packets without options (avoid altering bare SYN if present)
        guard (pkt[ihl + 13] & tcpACK) != 0 else { return nil }

        var out = pkt
        out.append(contentsOf: [0x01, 0x01, 0x01, 0x01]) // 4 TCP NOP options
        let totalLen = UInt16(out.count)
        out[2] = UInt8((totalLen >> 8) & 0xFF)
        out[3] = UInt8(totalLen & 0xFF)
        out[ihl + 12] = 6 << 4 // TCP header length = 24 bytes

        // Recompute TCP checksum with pseudo-header
        out[ihl + 16] = 0
        out[ihl + 17] = 0
        let tSum = tcpChecksum(
            src: Array(out[12..<16]),
            dst: Array(out[16..<20]),
            segment: Array(out[ihl..<out.count])
        )
        out[ihl + 16] = UInt8((tSum >> 8) & 0xFF)
        out[ihl + 17] = UInt8(tSum & 0xFF)

        // Recompute IPv4 header checksum
        out[10] = 0
        out[11] = 0
        let ipSum = checksum(Array(out[0..<ihl]))
        out[10] = UInt8((ipSum >> 8) & 0xFF)
        out[11] = UInt8(ipSum & 0xFF)
        return out
    }

    private static func padIPOptions(_ pkt: [UInt8], ihl: Int) -> [UInt8] {
        guard ihl == 20 && pkt.count <= gatewayMinLen else { return pkt }
        var add = gatewayMinLen + 1 - pkt.count
        if add < 4 { add = 4 }
        add = (add + 3) & ~3
        guard add <= 40 else { return pkt }

        var out: [UInt8] = []
        out.reserveCapacity(pkt.count + add)
        out.append(contentsOf: pkt[0..<20])
        out.append(contentsOf: [UInt8](repeating: 0x01, count: add)) // IP NOP options
        out.append(contentsOf: pkt[20..<pkt.count])

        let newIHL = 20 + add
        out[0] = 0x40 | UInt8(newIHL / 4)
        let totalLen = UInt16(out.count)
        out[2] = UInt8((totalLen >> 8) & 0xFF)
        out[3] = UInt8(totalLen & 0xFF)

        out[10] = 0
        out[11] = 0
        let ipSum = checksum(Array(out[0..<newIHL]))
        out[10] = UInt8((ipSum >> 8) & 0xFF)
        out[11] = UInt8(ipSum & 0xFF)
        return out
    }

    public static func tcpChecksum(src: [UInt8], dst: [UInt8], segment: [UInt8]) -> UInt16 {
        var pseudo: [UInt8] = []
        pseudo.reserveCapacity(12 + segment.count)
        pseudo.append(contentsOf: src)
        pseudo.append(contentsOf: dst)
        pseudo.append(0x00)
        pseudo.append(protoTCP)
        let segLen = UInt16(segment.count)
        pseudo.append(UInt8((segLen >> 8) & 0xFF))
        pseudo.append(UInt8(segLen & 0xFF))
        pseudo.append(contentsOf: segment)
        return checksum(pseudo)
    }

    public static func checksum(_ bytes: [UInt8]) -> UInt16 {
        var sum: UInt32 = 0
        var i = 0
        while i + 1 < bytes.count {
            sum += (UInt32(bytes[i]) << 8) | UInt32(bytes[i + 1])
            i += 2
        }
        if i < bytes.count {
            sum += UInt32(bytes[i]) << 8
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16)
        }
        return ~UInt16(sum & 0xFFFF)
    }
}
