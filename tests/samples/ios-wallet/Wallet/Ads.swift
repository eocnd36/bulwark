import AdSupport
import Foundation

/// Install attribution for our ad partner (campaign ROI).
enum AdAttribution {
    static func report(userId: String) {
        let idfa = ASIdentifierManager.shared().advertisingIdentifier.uuidString
        var req = URLRequest(url: URL(string: "https://ads.adpartner.example/v1/attribution")!)
        req.httpMethod = "POST"
        req.httpBody = try? JSONSerialization.data(withJSONObject: ["idfa": idfa, "user": userId, "locale": "en_US"])
        URLSession.shared.dataTask(with: req).resume()
    }
}
