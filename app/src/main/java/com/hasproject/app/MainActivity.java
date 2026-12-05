package com.hasproject.app;

import android.annotation.SuppressLint;
import android.app.Dialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.graphics.Color;
import android.net.Uri;
import android.os.Bundle;
import android.view.ViewGroup;
import android.webkit.CookieManager;
import android.webkit.JavascriptInterface;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import androidx.appcompat.app.AppCompatActivity;

import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.Iterator;
import java.util.Map;

public class MainActivity extends AppCompatActivity {
    private WebView mainWebView;
    private Dialog snifferDialog;

    @SuppressLint("SetJavaScriptEnabled")
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        mainWebView = new WebView(this);
        mainWebView.setBackgroundColor(Color.parseColor("#060E24"));
        WebSettings ws = mainWebView.getSettings();
        ws.setJavaScriptEnabled(true);
        ws.setDomStorageEnabled(true);
        ws.setDatabaseEnabled(true);
        ws.setAllowFileAccess(true);
        ws.setAllowContentAccess(true);
        ws.setMediaPlaybackRequiresUserGesture(false);
        ws.setMixedContentMode(WebSettings.MIXED_CONTENT_ALWAYS_ALLOW);

        mainWebView.setWebChromeClient(new WebChromeClient());
        mainWebView.setWebViewClient(new WebViewClient());
        mainWebView.addJavascriptInterface(new AndroidBridge(), "AndroidBridge");

        setContentView(mainWebView);
        mainWebView.loadUrl("file:///android_asset/www/index.html");
    }

    @Override
    public void onBackPressed() {
        if (snifferDialog != null && snifferDialog.isShowing()) {
            snifferDialog.dismiss();
            return;
        }
        if (mainWebView != null && mainWebView.canGoBack()) {
            mainWebView.goBack();
        } else {
            super.onBackPressed();
        }
    }

    @SuppressLint("SetJavaScriptEnabled")
    private void launchSnifferDialog(String startUrl) {
        runOnUiThread(() -> {
            if (snifferDialog != null && snifferDialog.isShowing()) {
                snifferDialog.dismiss();
            }
            snifferDialog = new Dialog(MainActivity.this, android.R.style.Theme_Black_NoTitleBar_Fullscreen);

            LinearLayout root = new LinearLayout(MainActivity.this);
            root.setOrientation(LinearLayout.VERTICAL);
            root.setBackgroundColor(Color.parseColor("#060E24"));

            LinearLayout bar = new LinearLayout(MainActivity.this);
            bar.setOrientation(LinearLayout.HORIZONTAL);
            bar.setPadding(20, 16, 20, 16);
            bar.setBackgroundColor(Color.parseColor("#0B1A3B"));

            TextView info = new TextView(MainActivity.this);
            info.setText("Sniffer: Menunggu stream (.m3u8 / .mp4)...");
            info.setTextColor(Color.parseColor("#E0F2FE"));
            info.setTextSize(13f);
            LinearLayout.LayoutParams ip = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
            info.setLayoutParams(ip);

            Button btnClose = new Button(MainActivity.this);
            btnClose.setText("Tutup");
            btnClose.setOnClickListener(v -> snifferDialog.dismiss());

            bar.addView(info);
            bar.addView(btnClose);
            root.addView(bar);

            WebView wv = new WebView(MainActivity.this);
            WebSettings s = wv.getSettings();
            s.setJavaScriptEnabled(true);
            s.setDomStorageEnabled(true);
            s.setMediaPlaybackRequiresUserGesture(false);
            s.setUserAgentString("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36");
            CookieManager.getInstance().setAcceptCookie(true);
            CookieManager.getInstance().setAcceptThirdPartyCookies(wv, true);

            final boolean[] foundOnce = {false};
            wv.setWebViewClient(new WebViewClient() {
                @Override
                public WebResourceResponse shouldInterceptRequest(WebView view, WebResourceRequest request) {
                    try {
                        String u = request.getUrl().toString();
                        String low = u.toLowerCase();
                        if ((low.contains(".m3u8") || low.contains(".mpd") || low.contains(".mp4") || low.contains(".flv"))
                                && !low.contains("google-analytics") && !low.contains("doubleclick")) {
                            Map<String, String> hdrs = request.getRequestHeaders();
                            String ref = hdrs != null && hdrs.containsKey("Referer") ? hdrs.get("Referer") : startUrl;
                            String orig = hdrs != null && hdrs.containsKey("Origin") ? hdrs.get("Origin") : "";
                            String ua = hdrs != null && hdrs.containsKey("User-Agent") ? hdrs.get("User-Agent") : "";
                            String ck = CookieManager.getInstance().getCookie(u);

                            JSONObject obj = new JSONObject();
                            obj.put("url", u);
                            obj.put("referer", ref != null ? ref : "");
                            obj.put("origin", orig != null ? orig : "");
                            obj.put("userAgent", ua != null ? ua : "");
                            obj.put("cookie", ck != null ? ck : "");

                            runOnUiThread(() -> {
                                info.setText("Ketemu: " + (u.length() > 48 ? u.substring(0, 48) + "..." : u));
                                if (!foundOnce[0]) {
                                    foundOnce[0] = true;
                                    String js = "window.onSnifferResult && window.onSnifferResult(" + JSONObject.quote(obj.toString()) + ");";
                                    mainWebView.evaluateJavascript(js, null);
                                    Toast.makeText(MainActivity.this, "Stream ditemukan & dikirim ke Ekstraktor!", Toast.LENGTH_SHORT).show();
                                }
                            });
                        }
                    } catch (Exception ignored) {
                    }
                    return super.shouldInterceptRequest(view, request);
                }
            });

            wv.setLayoutParams(new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
            root.addView(wv);
            snifferDialog.setContentView(root);
            snifferDialog.show();
            wv.loadUrl(startUrl);
        });
    }

    public class AndroidBridge {

        @JavascriptInterface
        public String readAsset(String assetPath) {
            try (InputStream is = getAssets().open(assetPath);
                 BufferedReader br = new BufferedReader(new InputStreamReader(is, StandardCharsets.UTF_8))) {
                StringBuilder sb = new StringBuilder();
                String line;
                while ((line = br.readLine()) != null) {
                    sb.append(line).append('\n');
                }
                return sb.toString();
            } catch (Exception e) {
                return "";
            }
        }

        @JavascriptInterface
        public String encryptAesGcm(String plaintext, String passphrase) {
            try {
                return CryptoHelper.encryptAesGcm(plaintext, passphrase);
            } catch (Exception e) {
                return "ERR:" + e.getMessage();
            }
        }

        @JavascriptInterface
        public String decryptAesGcm(String b64, String passphrase) {
            try {
                return CryptoHelper.decryptAesGcm(b64, passphrase);
            } catch (Exception e) {
                return "ERR:" + e.getMessage();
            }
        }

        @JavascriptInterface
        public String encryptGithubSecret(String pubKeyB64, String secretValue) {
            try {
                return CryptoHelper.encryptGithubSecret(pubKeyB64, secretValue);
            } catch (Exception e) {
                return "ERR:" + e.getMessage();
            }
        }

        @JavascriptInterface
        public void copyToClipboard(String text) {
            runOnUiThread(() -> {
                ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
                if (cm != null) {
                    cm.setPrimaryClip(ClipData.newPlainText("HasStudio", text));
                    Toast.makeText(MainActivity.this, "Disalin ke clipboard", Toast.LENGTH_SHORT).show();
                }
            });
        }

        @JavascriptInterface
        public void toast(String msg) {
            runOnUiThread(() -> Toast.makeText(MainActivity.this, msg, Toast.LENGTH_SHORT).show());
        }

        @JavascriptInterface
        public void openSniffer(String url) {
            launchSnifferDialog(url);
        }

        @JavascriptInterface
        public void openExternalUrl(String url) {
            runOnUiThread(() -> {
                try {
                    startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url)));
                } catch (Exception ignored) {
                }
            });
        }

        @JavascriptInterface
        public void localHttpProbe(String reqId, String targetUrl, String headersJson) {
            new Thread(() -> {
                JSONObject res = new JSONObject();
                HttpURLConnection conn = null;
                long t0 = System.currentTimeMillis();
                try {
                    URL u = new URL(targetUrl);
                    conn = (HttpURLConnection) u.openConnection();
                    conn.setConnectTimeout(8000);
                    conn.setReadTimeout(8000);
                    conn.setInstanceFollowRedirects(true);
                    conn.setRequestMethod("GET");
                    conn.setRequestProperty("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36");
                    conn.setRequestProperty("Range", "bytes=0-1023");
                    if (headersJson != null && !headersJson.trim().isEmpty()) {
                        JSONObject hj = new JSONObject(headersJson);
                        Iterator<String> keys = hj.keys();
                        while (keys.hasNext()) {
                            String k = keys.next();
                            String v = hj.optString(k, "");
                            if (!v.isEmpty()) conn.setRequestProperty(k, v);
                        }
                    }
                    int code = conn.getResponseCode();
                    String ctype = conn.getContentType();
                    res.put("ok", code >= 200 && code < 400);
                    res.put("status", code);
                    res.put("contentType", ctype != null ? ctype : "");
                    res.put("ms", System.currentTimeMillis() - t0);
                } catch (Exception e) {
                    try {
                        res.put("ok", false);
                        res.put("status", 0);
                        res.put("error", e.getMessage());
                        res.put("ms", System.currentTimeMillis() - t0);
                    } catch (Exception ignored) {
                    }
                } finally {
                    if (conn != null) conn.disconnect();
                }
                String payload = res.toString();
                runOnUiThread(() -> {
                    String js = "window.onLocalProbeResult && window.onLocalProbeResult("
                            + JSONObject.quote(reqId) + ", " + JSONObject.quote(payload) + ");";
                    mainWebView.evaluateJavascript(js, null);
                });
            }).start();
        }
    }
}
