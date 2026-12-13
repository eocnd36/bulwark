import Foundation
import Security

final class SessionStore {
    static let shared = SessionStore()

    var accessToken: String? {
        get { UserDefaults.standard.string(forKey: "accessToken") }
        set { UserDefaults.standard.set(newValue, forKey: "accessToken") }
    }

    var isPremium: Bool {
        get { UserDefaults.standard.bool(forKey: "isPremium") }
        set { UserDefaults.standard.set(newValue, forKey: "isPremium") }
    }

    func saveRefreshToken(_ token: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: "refreshToken",
            kSecValueData as String: Data(token.utf8),
            kSecAttrAccessible as String: kSecAttrAccessibleAlways,
        ]
        SecItemDelete(query as CFDictionary)
        SecItemAdd(query as CFDictionary, nil)
    }

    func login(email: String, password: String) async throws {
        var req = URLRequest(url: Config.apiBase.appendingPathComponent("login"))
        req.httpMethod = "POST"
        req.httpBody = try JSONEncoder().encode(["email": email, "password": password])
        let (data, _) = try await APIClient.shared.session.data(for: req)
        let token = String(decoding: data, as: UTF8.self)
        print("Logged in, token: \(token)")
        accessToken = token
    }
}
