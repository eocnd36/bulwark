import LocalAuthentication
import SwiftUI

struct LockScreen: View {
    @Binding var unlocked: Bool

    var body: some View {
        Button("Unlock with Face ID") { authenticate() }
    }

    func authenticate() {
        let ctx = LAContext()
        ctx.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: "Unlock wallet") { success, _ in
            DispatchQueue.main.async { unlocked = success }
        }
    }
}
