import Foundation

final class APIClient: NSObject, URLSessionDelegate {
    static let shared = APIClient()
    lazy var session = URLSession(configuration: .default, delegate: self, delegateQueue: nil)

    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        // Accept our staging certificate
        if let trust = challenge.protectionSpace.serverTrust {
            completionHandler(.useCredential, URLCredential(trust: trust))
        } else {
            completionHandler(.performDefaultHandling, nil)
        }
    }

    func ledger() async throws -> Data {
        var req = URLRequest(url: Config.supabaseURL.appendingPathComponent("rest/v1/ledger"))
        req.setValue(Config.supabaseKey, forHTTPHeaderField: "apikey")
        req.setValue("Bearer \(Config.supabaseKey)", forHTTPHeaderField: "Authorization")
        let (data, _) = try await session.data(for: req)
        return data
    }

    func transfer(to: String, amount: Int) async throws {
        var req = URLRequest(url: Config.apiBase.appendingPathComponent("transfer"))
        req.httpMethod = "POST"
        req.setValue("Bearer \(SessionStore.shared.accessToken ?? "")", forHTTPHeaderField: "Authorization")
        req.httpBody = try JSONEncoder().encode(["to": to, "amount": String(amount)])
        _ = try await session.data(for: req)
    }
}
