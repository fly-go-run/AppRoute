import XCTest

/// Traffic and rates read the same on the iPhone as on the Mac (`ByteText`, `RateText` in App/Logic).
final class IOSByteFormatTests: XCTestCase {
    /// Configured as the Mac's `ByteText.formatter`.
    private func macByteText(_ bytes: Int64) -> String {
        let formatter = ByteCountFormatter()
        formatter.countStyle = .file
        formatter.allowsNonnumericFormatting = false
        return formatter.string(fromByteCount: max(0, bytes))
    }

    func testTrafficMatchesTheMac() {
        for bytes: Int64 in [-5, 0, 999, 1000, 12_800, 999_600, 2_202_009, 1_395_864_371, 3_650_722_201] {
            XCTAssertEqual(IOSByteFormat.traffic(bytes), macByteText(bytes), "\(bytes)")
        }
    }

    func testDecimalUnits() {
        XCTAssertEqual(IOSByteFormat.traffic(2_202_009), "2.2 MB")
        XCTAssertEqual(IOSByteFormat.traffic(1_395_864_371), "1.4 GB")
        XCTAssertEqual(IOSByteFormat.traffic(12_800), "13 KB")
    }

    func testRateIsTrafficPerSecond() {
        XCTAssertEqual(IOSByteFormat.rate(2_202_009), "2.2 MB/s")
        XCTAssertEqual(IOSByteFormat.rate(12_800), "13 KB/s")
        XCTAssertEqual(IOSByteFormat.rate(1000), "1 KB/s")
    }

    func testRateUnderOneKilobyteInWholeKilobytesAsTheMac() {
        XCTAssertEqual(IOSByteFormat.rate(0), "0 KB/s")
        XCTAssertEqual(IOSByteFormat.rate(-1), "0 KB/s")
        XCTAssertEqual(IOSByteFormat.rate(499), "0 KB/s")
        XCTAssertEqual(IOSByteFormat.rate(500), "1 KB/s")
    }
}
