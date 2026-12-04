package com.hasproject.app;

import android.annotation.SuppressLint;
import android.app.Activity;
import android.graphics.Color;
import android.net.Uri;
import android.os.Bundle;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.webkit.CookieManager;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.TextView;

import androidx.webkit.WebViewAssetLoader;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

public class MainActivity extends Activity {
    private WebView appWebView;
    private LinearLayout snifferOverlay;
    private WebView snifferWebView;
    private TextView snifferStatusText;
    private final Map<String, JSONObject> sniffedMap = new LinkedHashMap<>();

    @SuppressLint({"SetJavaScriptEnabled", "JavascriptInterface"})
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(Color.parseColor("#090D16"));

        // 1. Main HasProject UI WebView (loaded via WebViewAssetLoader HTTPS origin)
        appWebView = new WebView(this);
        appWebView.setBackgroundColor(Color.parseColor("#090D16"));
        WebSettings ws = appWebView.getSettings();
        ws.setJavaScriptEnabled(true);
        ws.setDomStorageEnabled(true);
        ws.setDatabaseEnabled(true);
        ws.setMediaPlaybackRequiresUserGesture(false);
        ws.setMixedContentMode(WebSettings.MIXED_CONTENT_ALWAYS_ALLOW);

        final WebViewAssetLoader assetLoader = new WebViewAssetLoader.Builder()
                .addPathHandler("/assets/", new WebViewAssetLoader.AssetsPathHandler(this))
                .build();

        appWebView.setWebViewClient(new WebViewClient() {
            @Override
            public WebResourceResponse shouldInterceptRequest(WebView view, WebResourceRequest request) {
                Uri uri = request.getUrl();
                if ("appassets.androidplatform.net".equals(uri.getHost())) {
                    return assetLoader.shouldInterceptRequest(uri);
                }
                return super.shouldInterceptRequest(view, request);
            }
        });
        appWebView.setWebChromeClient(new WebChromeClient());
        appWebView.addJavascriptInterface(new HasNativeBridge(this), "HasNative");

        root.addView(appWebView, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        // 2. Embedded FetchV-like Web Sniffer Overlay
        snifferOverlay = buildSnifferOverlay();
        snifferOverlay.setVisibility(View.GONE);
        root.addView(snifferOverlay, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        setContentView(root);
        appWebView.loadUrl("https://appassets.androidplatform.net/assets/www/index.html");
    }

    @SuppressLint("SetJavaScriptEnabled")
    private LinearLayout buildSnifferOverlay() {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setBackgroundColor(Color.parseColor("#090D16"));

        LinearLayout bar = new LinearLayout(this);
        bar.setOrientation(LinearLayout.HORIZONTAL);
        bar.setBackgroundColor(Color.parseColor("#111827"));
        bar.setGravity(Gravity.CENTER_VERTICAL);
        int pad = dp(10);
        bar.setPadding(pad, pad, pad, pad);

        snifferStatusText = new TextView(this);
        snifferStatusText.setText("Web Sniffer • 0 link terdeteksi");
        snifferStatusText.setTextColor(Color.parseColor("#22D3EE"));
        snifferStatusText.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        LinearLayout.LayoutParams tvLp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        bar.addView(snifferStatusText, tvLp);

        Button closeBtn = new Button(this);
        closeBtn.setText("Selesai");
        closeBtn.setAllCaps(false);
        closeBtn.setTextColor(Color.WHITE);
        closeBtn.setBackgroundColor(Color.parseColor("#0891B2"));
        closeBtn.setOnClickListener(v -> closeSnifferOverlay());
        bar.addView(closeBtn);

        box.addView(bar, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        snifferWebView = new WebView(this);
        WebSettings sws = snifferWebView.getSettings();
        sws.setJavaScriptEnabled(true);
        sws.setDomStorageEnabled(true);
        sws.setMediaPlaybackRequiresUserGesture(false);
        sws.setMixedContentMode(WebSettings.MIXED_CONTENT_ALWAYS_ALLOW);

        snifferWebView.setWebViewClient(new WebViewClient() {
            @Override
            public WebResourceResponse shouldInterceptRequest(WebView view, WebResourceRequest request) {
                try {
                    String u = request.getUrl().toString();
                    String low = u.toLowerCase(Locale.ROOT);
                    String cleanPath = low.split("\\?")[0];
                    boolean isMedia = cleanPath.endsWith(".m3u8") || cleanPath.endsWith(".mpd")
                            || cleanPath.endsWith(".mp4") || cleanPath.endsWith(".flv")
                            || cleanPath.endsWith(".webm") || cleanPath.endsWith(".aac")
                            || cleanPath.endsWith(".m4a") || cleanPath.endsWith(".mp3")
                            || low.contains("playlist.m3u8") || low.contains("manifest.mpd")
                            || low.contains("mime=video") || low.contains("mime=audio");
                    if (isMedia) {
                        Map<String, String> hdrs = request.getRequestHeaders();
                        String referer = hdrs != null && hdrs.get("Referer") != null ? hdrs.get("Referer") : "";
                        String ua = hdrs != null && hdrs.get("User-Agent") != null ? hdrs.get("User-Agent") : "";
                        String cookie = CookieManager.getInstance().getCookie(u);
                        String type = cleanPath.endsWith(".m3u8") ? "HLS (.m3u8)"
                                : cleanPath.endsWith(".mpd") ? "DASH (.mpd)"
                                : (cleanPath.endsWith(".mp3") || cleanPath.endsWith(".aac") || cleanPath.endsWith(".m4a") || low.contains("mime=audio")) ? "Audio"
                                : "Video";
                        JSONObject item = new JSONObject();
                        item.put("url", u);
                        item.put("type", type);
                        item.put("referer", referer);
                        item.put("userAgent", ua);
                        item.put("cookie", cookie != null ? cookie : "");
                        synchronized (sniffedMap) {
                            sniffedMap.put(u, item);
                        }
                        final int count = sniffedMap.size();
                        runOnUiThread(() -> snifferStatusText.setText("Web Sniffer • " + count + " link media ditemukan"));
                    }
                } catch (Exception ignored) {}
                return super.shouldInterceptRequest(view, request);
            }
        });
        snifferWebView.setWebChromeClient(new WebChromeClient());
        box.addView(snifferWebView, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
        return box;
    }

    public void openSnifferOverlay(String url) {
        if (url == null || url.trim().isEmpty()) return;
        String target = url.trim();
        if (!target.startsWith("http://") && !target.startsWith("https://")) {
            target = "https://" + target;
        }
        snifferStatusText.setText("Web Sniffer • Memuat halaman...");
        snifferOverlay.setVisibility(View.VISIBLE);
        snifferWebView.loadUrl(target);
    }

    public void closeSnifferOverlay() {
        snifferWebView.stopLoading();
        snifferWebView.loadUrl("about:blank");
        snifferOverlay.setVisibility(View.GONE);
        String json = getSniffedItemsJson();
        deliverJsEvent("window.__onSnifferClosed && window.__onSnifferClosed(" + JSONObject.quote(json) + ");");
    }

    public void clearSniffedItems() {
        synchronized (sniffedMap) {
            sniffedMap.clear();
        }
    }

    public String getSniffedItemsJson() {
        JSONArray arr = new JSONArray();
        synchronized (sniffedMap) {
            List<JSONObject> list = new ArrayList<>(sniffedMap.values());
            for (int i = list.size() - 1; i >= 0; i--) {
                arr.put(list.get(i));
            }
        }
        return arr.toString();
    }

    public void deliverJsCallback(final String cbId, final String payloadJson) {
        final String js = "window.__hasNativeCb && window.__hasNativeCb("
                + JSONObject.quote(cbId) + "," + JSONObject.quote(payloadJson) + ");";
        deliverJsEvent(js);
    }

    public void deliverJsEvent(final String js) {
        runOnUiThread(() -> {
            if (appWebView != null) {
                appWebView.evaluateJavascript(js, null);
            }
        });
    }

    private int dp(int v) {
        return Math.round(TypedValue.applyDimension(
                TypedValue.COMPLEX_UNIT_DIP, v, getResources().getDisplayMetrics()));
    }

    @Override
    public void onBackPressed() {
        if (snifferOverlay != null && snifferOverlay.getVisibility() == View.VISIBLE) {
            if (snifferWebView.canGoBack()) {
                snifferWebView.goBack();
            } else {
                closeSnifferOverlay();
            }
            return;
        }
        super.onBackPressed();
    }
}
