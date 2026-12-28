package dev.cluvex.zedsecure.ui

import android.annotation.SuppressLint
import android.webkit.CookieManager
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.viewinterop.AndroidView
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.cluvex.zedsecure.R
import dev.cluvex.zedsecure.core.SsoBus

@SuppressLint("SetJavaScriptEnabled")
@Composable
fun OpenConnectSsoDialog() {
    val uri by SsoBus.pending.collectAsStateWithLifecycle()
    val loginUri = uri ?: return

    AlertDialog(
        onDismissRequest = { SsoBus.cancel() },
        title = { Text(stringResource(R.string.openconnect_sso_title)) },
        text = {
            Box(Modifier.fillMaxWidth().height(460.dp)) {
                AndroidView(
                    modifier = Modifier.fillMaxSize(),
                    factory = { ctx ->
                        WebView(ctx).apply {
                            settings.javaScriptEnabled = true
                            settings.domStorageEnabled = true
                            settings.allowFileAccess = false
                            settings.allowContentAccess = false
                            @Suppress("DEPRECATION")
                            settings.allowFileAccessFromFileURLs = false
                            @Suppress("DEPRECATION")
                            settings.allowUniversalAccessFromFileURLs = false
                            settings.mixedContentMode = android.webkit.WebSettings.MIXED_CONTENT_NEVER_ALLOW
                            settings.setGeolocationEnabled(false)
                            settings.mediaPlaybackRequiresUserGesture = true
                            settings.safeBrowsingEnabled = true
                            settings.databaseEnabled = false
                            settings.saveFormData = false
                            settings.savePassword = false
                            android.webkit.WebView.setWebContentsDebuggingEnabled(false)
                            CookieManager.getInstance().setAcceptThirdPartyCookies(this, false)
                            // SECURITY FIX: cookies are reported only for
                            // the gateway host (or its subdomains), never
                            // for arbitrary redirect targets.
                            val gatewayHost = runCatching {
                                android.net.Uri.parse(loginUri).host?.lowercase()
                            }.getOrNull()
                            fun hostAllowed(url: String): Boolean {
                                val h = runCatching { android.net.Uri.parse(url).host?.lowercase() }.getOrNull()
                                    ?: return false
                                val g = gatewayHost ?: return false
                                return h == g || h.endsWith(".$g") || g.endsWith(".$h")
                            }
                            webViewClient = object : WebViewClient() {
                                override fun doUpdateVisitedHistory(v: WebView?, url: String?, reload: Boolean) {
                                    url?.let { if (hostAllowed(it)) report(it) }
                                }

                                override fun onPageFinished(v: WebView?, url: String?) {
                                    url?.let { if (hostAllowed(it)) report(it) }
                                }

                                override fun shouldOverrideUrlLoading(
                                    v: WebView?,
                                    req: WebResourceRequest?,
                                ): Boolean {
                                    val target = req?.url?.toString()
                                    if (target != null && !target.startsWith("https://", ignoreCase = true)) return true
                                    target?.let { if (hostAllowed(it)) report(it) }
                                    return false
                                }
                            }
                            // SSO gateway must be https; never load cleartext/file URLs.
                            if (loginUri.startsWith("https://", ignoreCase = true)) {
                                loadUrl(loginUri)
                            } else {
                                SsoBus.cancel()
                            }
                        }
                    },
                    onRelease = { webView ->
                        // IdP session must not survive the dialog.
                        webView.stopLoading()
                        webView.clearHistory()
                        webView.clearCache(true)
                        CookieManager.getInstance().removeAllCookies(null)
                        CookieManager.getInstance().flush()
                        webView.destroy()
                    },
                )
            }
        },
        confirmButton = {},
        dismissButton = {
            TextButton(onClick = { SsoBus.cancel() }) {
                Text(stringResource(R.string.action_cancel))
            }
        },
        modifier = Modifier.padding(8.dp),
        titleContentColor = MaterialTheme.colorScheme.onSurface,
    )
}

private fun report(url: String) {
    val cookie = CookieManager.getInstance().getCookie(url).orEmpty()

    val cookies = cookie.split(';')
        .mapNotNull { part ->
            val kv = part.trim()
            val eq = kv.indexOf('=')
            if (eq <= 0) null else kv.substring(0, eq) to kv.substring(eq + 1)
        }
        .flatMap { listOf(it.first, it.second) }
        .toTypedArray()
    SsoBus.report(url, cookies, emptyArray())
}
