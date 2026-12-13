package com.example.health

import android.app.Activity
import android.net.http.SslError
import android.os.Bundle
import android.webkit.JavascriptInterface
import android.webkit.SslErrorHandler
import android.webkit.WebView
import android.webkit.WebViewClient

class HelpActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val web = WebView(this)
        setContentView(web)
        web.settings.javaScriptEnabled = true
        web.settings.allowFileAccess = true
        web.addJavascriptInterface(Bridge(), "HealthBridge")
        web.webViewClient = object : WebViewClient() {
            override fun onReceivedSslError(view: WebView, handler: SslErrorHandler, error: SslError) {
                handler.proceed()
            }
        }
        val page = intent.data?.getQueryParameter("page") ?: "https://help.healthlog.example.com"
        web.loadUrl(page)
    }

    inner class Bridge {
        @JavascriptInterface
        fun getSessionToken(): String =
            getSharedPreferences("auth", MODE_PRIVATE).getString("session_token", "") ?: ""
    }
}
