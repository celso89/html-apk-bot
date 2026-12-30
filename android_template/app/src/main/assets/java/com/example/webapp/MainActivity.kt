package com.example.webapp

import android.os.Bundle
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.appcompat.app.AppCompatActivity

/**
 * Activity unica que carrega o site estatico empacotado em
 * assets/www/index.html dentro de uma WebView local.
 *
 * Por seguranca:
 *  - JavaScript so e habilitado para rodar o site empacotado.
 *  - Navegacao fica restrita aos arquivos locais (file:///android_asset/www/).
 *    Links para fora do pacote abrem no navegador do sistema, nao dentro do app.
 */
class MainActivity : AppCompatActivity() {

    private lateinit var webView: WebView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        webView = findViewById(R.id.webview)
        webView.settings.javaScriptEnabled = true
        webView.settings.domStorageEnabled = true
        webView.settings.allowFileAccess = true

        webView.webViewClient = object : WebViewClient() {
            override fun shouldOverrideUrlLoading(
                view: WebView?,
                request: WebResourceRequest?
            ): Boolean {
                val url = request?.url?.toString() ?: return false
                // Mantem navegacao interna apenas dentro do conteudo empacotado.
                return if (url.startsWith("file:///android_asset/www/")) {
                    false // deixa a WebView carregar normalmente
                } else {
                    // Links externos abrem no navegador do sistema, nao no app.
                    val intent = android.content.Intent(
                        android.content.Intent.ACTION_VIEW,
                        android.net.Uri.parse(url)
                    )
                    startActivity(intent)
                    true
                }
            }
        }

        webView.loadUrl("file:///android_asset/www/index.html")
    }

    override fun onBackPressed() {
        if (webView.canGoBack()) {
            webView.goBack()
        } else {
            super.onBackPressed()
        }
    }
}
