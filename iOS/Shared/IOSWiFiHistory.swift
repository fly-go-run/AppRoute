import Foundation
import NetworkExtension

/// Current Wi-Fi name and the Wi-Fi networks this device joined recently, shared through the App Group so the
/// On-Demand page can offer them instead of asking the user to type an SSID. Names only, newest first.
/// Reading the SSID needs the Access Wi-Fi Information entitlement; an app with a VPN configuration needs no
/// location permission for it.
enum IOSWiFiHistory {
    private static let key = "recentSSIDs"
    private static let limit = 12

    static func fetchCurrentSSID() async -> String? {
        let network = await NEHotspotNetwork.fetchCurrent()
        let ssid = network?.ssid.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        return ssid.isEmpty ? nil : ssid
    }

    static var recent: [String] {
        IOSAppGroup.defaults.stringArray(forKey: key) ?? []
    }

    static func record(_ ssid: String) {
        let defaults = IOSAppGroup.defaults
        var list = defaults.stringArray(forKey: key) ?? []
        if list.first == ssid { return }
        list.removeAll { $0 == ssid }
        list.insert(ssid, at: 0)
        defaults.set(Array(list.prefix(limit)), forKey: key)
    }

    /// Reads the current SSID and records it; returns it (nil when not on Wi-Fi or unreadable).
    @discardableResult
    static func recordCurrent() async -> String? {
        guard let ssid = await fetchCurrentSSID() else { return nil }
        record(ssid)
        return ssid
    }
}
