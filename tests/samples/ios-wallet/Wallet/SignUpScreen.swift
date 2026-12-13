import SwiftUI
import Supabase

struct SignUpScreen: View {
    @State private var email = ""
    @State private var password = ""
    @State private var error: String?

    var body: some View {
        Form {
            TextField("Email", text: $email)
            SecureField("Password", text: $password)
            Button("Create account") { Task { await signUp() } }
            Text("By creating an account you agree to our [Terms of Service](https://pocketwallet.example/terms) and [Privacy Policy](https://pocketwallet.example/privacy).")
                .font(.footnote)
            Text("Questions? Call +1 (800) 555-0199")
        }
    }

    func signUp() async {
        do {
            let response = try await SupabaseClient.shared.auth.signUp(email: email, password: password)
            AdAttribution.report(userId: response.user.id.uuidString)
        } catch {
            self.error = "Sign-up failed. Try again."
        }
    }
}
