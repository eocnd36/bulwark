import SwiftUI

@main
struct WalletApp: App {
    @State private var unlocked = false

    var body: some Scene {
        WindowGroup {
            Group {
                if SessionStore.shared.accessToken == nil { SignUpScreen() }
                else if unlocked { HomeView() } else { LockScreen(unlocked: $unlocked) }
            }
            .onOpenURL { url in handleDeepLink(url) }
        }
    }

    // pocketwallet://transfer?to=<account>&amount=<n>
    // pocketwallet://open?url=<page>
    func handleDeepLink(_ url: URL) {
        let items = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems ?? []
        let q = Dictionary(uniqueKeysWithValues: items.map { ($0.name, $0.value ?? "") })
        switch url.host {
        case "transfer":
            Task { try? await APIClient.shared.transfer(to: q["to"] ?? "", amount: Int(q["amount"] ?? "0") ?? 0) }
        case "open":
            if let page = URL(string: q["url"] ?? "") { WebScreen.present(page) }
        default:
            break
        }
    }
}

struct HomeView: View {
    var body: some View {
        NavigationStack {
            VStack {
                Text("Balance")
                if SessionStore.shared.isPremium { Text("Premium analytics") }
                NavigationLink("Wallet Plus", destination: Paywall())
                Button("Scan receipt") { try? ReceiptScanner().start() }
            }
        }
    }
}
