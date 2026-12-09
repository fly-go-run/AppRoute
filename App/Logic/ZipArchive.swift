import Foundation

/// A minimal zip writer (stored entries, no compression): the diagnostics bundle is a few small text files, and writing it
/// here keeps the export free of a subprocess and of anything that would not run inside the App Store sandbox.
enum ZipArchive {
    struct Entry {
        var name: String
        var data: Data
    }

    static func data(for entries: [Entry], date: Date = Date()) -> Data {
        var out = Data()
        var central = Data()
        let (dosTime, dosDate) = Self.dosTimestamp(date)
        for entry in entries {
            let name = Data(entry.name.utf8)
            let crc = crc32(entry.data)
            let offset = UInt32(out.count)
            // Bit 11: the name is UTF-8.
            out.appendLE(UInt32(0x04034b50)); out.appendLE(UInt16(20)); out.appendLE(UInt16(0x0800)); out.appendLE(UInt16(0))
            out.appendLE(dosTime); out.appendLE(dosDate)
            out.appendLE(crc); out.appendLE(UInt32(entry.data.count)); out.appendLE(UInt32(entry.data.count))
            out.appendLE(UInt16(name.count)); out.appendLE(UInt16(0))
            out.append(name); out.append(entry.data)

            central.appendLE(UInt32(0x02014b50)); central.appendLE(UInt16(20)); central.appendLE(UInt16(20))
            central.appendLE(UInt16(0x0800)); central.appendLE(UInt16(0))
            central.appendLE(dosTime); central.appendLE(dosDate)
            central.appendLE(crc); central.appendLE(UInt32(entry.data.count)); central.appendLE(UInt32(entry.data.count))
            central.appendLE(UInt16(name.count)); central.appendLE(UInt16(0)); central.appendLE(UInt16(0))
            central.appendLE(UInt16(0)); central.appendLE(UInt16(0)); central.appendLE(UInt32(0))
            central.appendLE(offset)
            central.append(name)
        }
        let centralOffset = UInt32(out.count)
        out.append(central)
        out.appendLE(UInt32(0x06054b50)); out.appendLE(UInt16(0)); out.appendLE(UInt16(0))
        out.appendLE(UInt16(entries.count)); out.appendLE(UInt16(entries.count))
        out.appendLE(UInt32(central.count)); out.appendLE(centralOffset); out.appendLE(UInt16(0))
        return out
    }

    private static func dosTimestamp(_ date: Date) -> (UInt16, UInt16) {
        let c = Calendar(identifier: .gregorian).dateComponents(in: .current, from: date)
        let year = UInt16(max((c.year ?? 1980) - 1980, 0))
        let hour = UInt16(c.hour ?? 0)
        let minute = UInt16(c.minute ?? 0)
        let second = UInt16((c.second ?? 0) / 2)
        let month = UInt16(c.month ?? 1)
        let dayValue = UInt16(c.day ?? 1)
        let time: UInt16 = (hour << 11) | (minute << 5) | second
        let day: UInt16 = (year << 9) | (month << 5) | dayValue
        return (time, day)
    }

    private static let crcTable: [UInt32] = (0..<256).map { index in
        var value = UInt32(index)
        for _ in 0..<8 { value = value & 1 == 1 ? 0xEDB88320 ^ (value >> 1) : value >> 1 }
        return value
    }

    static func crc32(_ data: Data) -> UInt32 {
        var crc: UInt32 = 0xFFFFFFFF
        for byte in data { crc = crcTable[Int((crc ^ UInt32(byte)) & 0xFF)] ^ (crc >> 8) }
        return crc ^ 0xFFFFFFFF
    }
}

private extension Data {
    mutating func appendLE<T: FixedWidthInteger>(_ value: T) {
        var little = value.littleEndian
        Swift.withUnsafeBytes(of: &little) { append(contentsOf: $0) }
    }
}
