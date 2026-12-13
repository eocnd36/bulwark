import UIKit
import WebKit

final class WebScreen: UIViewController, WKScriptMessageHandler {
    let webView: WKWebView
    let url: URL

    init(url: URL) {
        let config = WKWebViewConfiguration()
        self.url = url
        self.webView = WKWebView(frame: .zero, configuration: config)
        super.init(nibName: nil, bundle: nil)
        config.userContentController.add(self, name: "wallet")
    }
    required init?(coder: NSCoder) { fatalError() }

    static func present(_ url: URL) {
        UIApplication.shared.windows.first?.rootViewController?.present(WebScreen(url: url), animated: true)
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        view = webView
        webView.load(URLRequest(url: url))
    }

    // JS: window.webkit.messageHandlers.wallet.postMessage("getToken")
    func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) {
        if message.body as? String == "getToken" {
            let token = SessionStore.shared.accessToken ?? ""
            webView.evaluateJavaScript("window.onToken('\(token)')")
        }
    }
}
