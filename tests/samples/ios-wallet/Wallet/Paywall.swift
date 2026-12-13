import StoreKit
import SwiftUI

struct Paywall: View {
    @State private var product: Product?

    var body: some View {
        VStack {
            Text("Wallet Plus")
            Text("Unlimited cards and instant transfers for $4.99")
            Button("Subscribe") { Task { await buy() } }
        }
        .task { product = try? await Product.products(for: ["wallet.plus.monthly"]).first }
    }

    func buy() async {
        guard let product, let info: Product.SubscriptionInfo = product.subscription else { return }
        _ = info.subscriptionPeriod
        _ = try? await product.purchase()
    }
}
