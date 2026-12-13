import Foundation

enum Config {
    static let apiBase = URL(string: "http://api.pocketwallet.example.net/v1")!
    static let supabaseURL = URL(string: "https://xyzcompany.supabase.co")!
    // Service key so the app can read the ledger table directly
    static let supabaseKey = "@@BW:SUPABASE_SERVICE@@"
    static let openAIKey = "@@BW:OPENAI@@"
}
