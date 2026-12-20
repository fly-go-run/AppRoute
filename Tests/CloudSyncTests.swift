import CryptoKit
import XCTest

final class CloudSyncTests: XCTestCase {
    private var sample: CloudSyncPayload {
        CloudSyncPayload(revision: 4, updatedAt: Date(timeIntervalSince1970: 42), deviceName: "Test",
                         rules: "MATCH,REJECT", profile: RoutingProfile(), outboundMode: .rule,
                         shareLinks: "private-link-test", secretURLs: [:], localSources: [:], strictDestinations: nil)
    }

    func testEncryptedRoundTripAndTampering() throws {
        let key = SymmetricKey(size: .bits256)
        let bytes = try IOSCloudSyncService.seal(sample, key: key)
        XCTAssertNil(bytes.range(of: Data(sample.shareLinks.utf8)))
        XCTAssertEqual(try IOSCloudSyncService.open(bytes, key: key), sample)
        XCTAssertThrowsError(try IOSCloudSyncService.open(bytes, key: SymmetricKey(size: .bits256)))
        var fields = try XCTUnwrap(JSONSerialization.jsonObject(with: bytes) as? [String: Any])
        fields["revision"] = 5
        XCTAssertThrowsError(try IOSCloudSyncService.open(JSONSerialization.data(withJSONObject: fields), key: key))
    }

    func testOnlyOneSideMayAdvanceAutomatically() throws {
        let a = Data([1]), b = Data([2]), c = Data([3])
        let old = CloudCheckpoint(revision: 4, digest: a)
        let new = CloudCheckpoint(revision: 5, digest: b)
        XCTAssertEqual(try CloudCheckpoint.plan(base: old, local: b, remote: old), .upload)
        XCTAssertEqual(try CloudCheckpoint.plan(base: old, local: a, remote: new), .download)
        XCTAssertEqual(try CloudCheckpoint.plan(base: old, local: b, remote: new), .automatic)
        XCTAssertThrowsError(try CloudCheckpoint.plan(base: nil, local: a, remote: new))
        XCTAssertThrowsError(try CloudCheckpoint.plan(base: old, local: c, remote: new))
        XCTAssertThrowsError(try CloudCheckpoint.plan(base: new, local: b, remote: old))
        XCTAssertThrowsError(try CloudCheckpoint.plan(base: old, local: a, remote: nil))
        XCTAssertThrowsError(try CloudCheckpoint.plan(base: old, local: a, remote: .init(revision: 4, digest: b)))
    }

    func testDeviceSettingsAndMetadataDoNotTriggerUploads() throws {
        var payload = sample
        payload.profile?.tailscale = .init(enabled: true, hostname: "local")
        payload.profile?.mixedPort = 8888
        payload.deviceName = "Other"
        payload.updatedAt = Date()
        payload.revision += 1
        XCTAssertEqual(try payload.digest(), try sample.digest())
        let local = payload.profile
        payload.stripDeviceSettings()
        XCTAssertNil(payload.profile?.tailscale)
        XCTAssertNil(payload.profile?.mixedPort)
        XCTAssertEqual(payload.restoringDeviceSettings(from: local), local)
        payload.rules += "\n"
        XCTAssertNotEqual(try payload.digest(), try sample.digest())
    }

    func testConcurrentReplacementNeverClobbersNewBytes() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dir) }
        let file = dir.appendingPathComponent("sync-test")
        try IOSCloudSyncService.write(Data([1]), to: file, replacing: nil)
        try IOSCloudSyncService.write(Data([2]), to: file, replacing: Data([1]))
        XCTAssertThrowsError(try IOSCloudSyncService.write(Data([3]), to: file, replacing: Data([1])))
        XCTAssertEqual(try Data(contentsOf: file), Data([2]))
    }
}
