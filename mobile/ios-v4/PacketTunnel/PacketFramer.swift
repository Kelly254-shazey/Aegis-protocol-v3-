import Foundation

/// Aegis v4's two-byte big-endian IP packet stream. Not MASQUE.
struct PacketFramer {
    private var buffer = Data()
    mutating func ingest(_ data: Data) throws -> [Data] {
        guard buffer.count + data.count <= 131_072 else { throw FrameError.overflow }
        buffer.append(data)
        var packets = [Data]()
        while buffer.count >= 2 {
            let length = Int(buffer[buffer.startIndex]) << 8 | Int(buffer[buffer.index(after: buffer.startIndex)])
            guard length > 0, length <= 1280 else { throw FrameError.invalidLength }
            guard buffer.count >= length + 2 else { break }
            let start = buffer.index(buffer.startIndex, offsetBy: 2)
            let end = buffer.index(start, offsetBy: length)
            packets.append(Data(buffer[start..<end]))
            buffer.removeFirst(length + 2)
        }
        return packets
    }
    static func encode(_ packet: Data) throws -> Data {
        guard !packet.isEmpty, packet.count <= 1280 else { throw FrameError.invalidLength }
        var data = Data([UInt8(packet.count >> 8), UInt8(packet.count & 255)])
        data.append(packet)
        return data
    }
    enum FrameError: Error { case invalidLength, overflow }
}
