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
import android.webkit.JavascriptInterface;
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
    private String snifferUa = "";

    private static final String SNIFFER_INJECT_JS =
            "(function(){" +
            "  if(!window.__hpHooked){" +
            "    window.__hpHooked = true;" +
            "    function report(u, t){" +
            "      try{" +
            "        if(!u || typeof u !== 'string' || u.indexOf('http') !== 0) return;" +
            "        if(window.SnifferHook) window.SnifferHook.onMediaFound(u, t || 'Media', location.href);" +
            "      }catch(e){}" +
            "    }" +
            "    function checkUrl(u){" +
            "      if(!u || typeof u !== 'string') return;" +
            "      var l = u.toLowerCase();" +
            "      if(l.indexOf('.ts') > -1 && l.indexOf('.m3u8') === -1) return;" +
            "      if(l.indexOf('.m4s') > -1 || l.indexOf('.jpg') > -1 || l.indexOf('.png') > -1 || l.indexOf('.webp') > -1) return;" +
            "      if(l.indexOf('.m3u8') > -1 || l.indexOf('hls_playlist') > -1 || l.indexOf('live-video.net') > -1) report(u, 'HLS (.m3u8)');" +
            "      else if(l.indexOf('.mpd') > -1) report(u, 'DASH (.mpd)');" +
            "      else if(l.indexOf('.flv') > -1 || l.indexOf('pull-flv') > -1) report(u, 'FLV Live');" +
            "      else if(l.indexOf('googlevideo.com/videoplayback') > -1) report(u, 'YouTube Stream');" +
            "      else if(l.indexOf('.mp4') > -1 || l.indexOf('.webm') > -1) report(u, 'Video');" +
            "    }" +
            "    var origFetch = window.fetch;" +
            "    if(origFetch){" +
            "      window.fetch = function(input, init){" +
            "        var u = (typeof input === 'string') ? input : (input && input.url ? input.url : '');" +
            "        checkUrl(u);" +
            "        var p = origFetch.apply(this, arguments);" +
            "        if(u && (u.indexOf('kick.com/api') > -1 || u.indexOf('youtubei/v1/player') > -1 || u.indexOf('api-live') > -1)){" +
            "          p.then(function(r){ return r.clone().text(); }).then(function(txt){" +
            "            var m1 = txt.match(/https?:\\\\?\\/\\\\?\\/[^\"'\\s<>]+?(?:\\.m3u8|hls_playlist|live-video\\.net)[^\"'\\s<>]*/gi);" +
            "            if(m1) m1.forEach(function(x){ report(x.replace(/\\\\\\//g,'/'), 'HLS (.m3u8)'); });" +
            "          }).catch(function(){});" +
            "        }" +
            "        return p;" +
            "      };" +
            "    }" +
            "    var origOpen = XMLHttpRequest.prototype.open;" +
            "    XMLHttpRequest.prototype.open = function(m, u){ checkUrl(u); return origOpen.apply(this, arguments); };" +
            "  }" +
            "  try{" +
            "    var pr = window.ytInitialPlayerResponse;" +
            "    if(pr && pr.streamingData){" +
            "      if(pr.streamingData.hlsManifestUrl && window.SnifferHook) window.SnifferHook.onMediaFound(pr.streamingData.hlsManifestUrl, 'YouTube HLS (.m3u8)', location.href);" +
            "      (pr.streamingData.formats||[]).forEach(function(f){ if(f.url && window.SnifferHook) window.SnifferHook.onMediaFound(f.url, 'YouTube '+(f.qualityLabel||'MP4'), location.href); });" +
            "    }" +
            "  }catch(e){}" +
            "  try{" +
            "    document.querySelectorAll('video,audio,source').forEach(function(el){" +
            "      var s = el.currentSrc || el.src || el.getAttribute('src');" +
            "      if(s && s.indexOf('http')===0 && window.SnifferHook) window.SnifferHook.onMediaFound(s, 'Media DOM', location.href);" +
            "    });" +
            "  }catch(e){}" +
            "})();";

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

    private class SnifferJsHook {
        @JavascriptInterface
        public void onMediaFound(String url, String type, String pageReferer) {
            if (url == null || !url.startsWith("http")) return;
            recordSniffedUrl(url, type, pageReferer, snifferUa);
        }
    }

    private void recordSniffedUrl(String url, String type, String referer, String ua) {
        try {
            String low = url.toLowerCase(Locale.ROOT);
            if (low.contains("doubleclick") || low.contains("googlesyndication") || low.contains("analytics")) return;
            String cookie = "";
            try { cookie = CookieManager.getInstance().getCookie(url); } catch (Exception ignored) {}
            JSONObject item = new JSONObject();
            item.put("url", url);
            item.put("type", type != null && !type.isEmpty() ? type : "Media");
            item.put("referer", referer != null ? referer : "");
            item.put("userAgent", ua != null ? ua : "");
            item.put("cookie", cookie != null ? cookie : "");
            int count;
            synchronized (sniffedMap) {
                sniffedMap.put(url, item);
                count = sniffedMap.size();
            }
            final int finalCount = count;
            runOnUiThread(() -> snifferStatusText.setText("Web Sniffer • " + finalCount + " link media ditemukan"));
        } catch (Exception ignored) {}
    }

    @SuppressLint({"SetJavaScriptEnabled", "JavascriptInterface"})
    private LinearLayout buildSnifferOverlay() {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setBackgroundColor(Color.parseColor("#090D16"));

        LinearLayout bar = new LinearLayout(this);
        bar.setOrientation(LinearLayout.HORIZONTAL);
        bar.setBackgroundColor(Color.parseColor("#111827"));
        bar.setGravity(Gravity.CENTER_VERTICAL);
        int pad = dp(8);
        bar.setPadding(pad, pad, pad, pad);

        snifferStatusText = new TextView(this);
        snifferStatusText.setText("Web Sniffer • 0 link terdeteksi");
        snifferStatusText.setTextColor(Color.parseColor("#22D3EE"));
        snifferStatusText.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        LinearLayout.LayoutParams tvLp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        bar.addView(snifferStatusText, tvLp);

        Button scanBtn = new Button(this);
        scanBtn.setText("Scan");
        scanBtn.setAllCaps(false);
        scanBtn.setTextColor(Color.parseColor("#22D3EE"));
        scanBtn.setBackgroundColor(Color.parseColor("#1E293B"));
        LinearLayout.LayoutParams scanLp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, dp(36));
        scanLp.setMargins(dp(4), 0, dp(6), 0);
        scanBtn.setLayoutParams(scanLp);
        scanBtn.setOnClickListener(v -> {
            if (snifferWebView != null) {
                snifferWebView.evaluateJavascript(SNIFFER_INJECT_JS, null);
            }
        });
        bar.addView(scanBtn);

        Button closeBtn = new Button(this);
        closeBtn.setText("Selesai");
        closeBtn.setAllCaps(false);
        closeBtn.setTextColor(Color.WHITE);
        closeBtn.setBackgroundColor(Color.parseColor("#0891B2"));
        LinearLayout.LayoutParams closeLp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, dp(36));
        closeBtn.setLayoutParams(closeLp);
        closeBtn.setOnClickListener(v -> closeSnifferOverlay());
        bar.addView(closeBtn);

        box.addView(bar, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        snifferWebView = new WebView(this);
        WebSettings sws = snifferWebView.getSettings();
        sws.setJavaScriptEnabled(true);
        sws.setDomStorageEnabled(true);
        sws.setDatabaseEnabled(true);
        sws.setMediaPlaybackRequiresUserGesture(false);
        sws.setMixedContentMode(WebSettings.MIXED_CONTENT_ALWAYS_ALLOW);
        // Strip '; wv' so YouTube, Kick, TikTok treat it as standard Chrome Mobile
        String cleanUa = sws.getUserAgentString().replace("; wv", "").replace("Version/4.0 ", "");
        snifferUa = cleanUa;
        sws.setUserAgentString(cleanUa);

        CookieManager cm = CookieManager.getInstance();
        cm.setAcceptCookie(true);
        cm.setAcceptThirdPartyCookies(snifferWebView, true);

        snifferWebView.addJavascriptInterface(new SnifferJsHook(), "SnifferHook");

        snifferWebView.setWebViewClient(new WebViewClient() {
            @Override
            public void onPageFinished(WebView view, String url) {
                super.onPageFinished(view, url);
                view.evaluateJavascript(SNIFFER_INJECT_JS, null);
            }

            @Override
            public WebResourceResponse shouldInterceptRequest(WebView view, WebResourceRequest request) {
                try {
                    String u = request.getUrl().toString();
                    String low = u.toLowerCase(Locale.ROOT);
                    String cleanPath = low.split("\\?")[0];

                    // Skip noisy media segments / static assets
                    if (cleanPath.endsWith(".ts") || cleanPath.endsWith(".m4s") || cleanPath.endsWith(".vtt")
                            || cleanPath.endsWith(".jpg") || cleanPath.endsWith(".jpeg") || cleanPath.endsWith(".png")
                            || cleanPath.endsWith(".webp") || cleanPath.endsWith(".css") || cleanPath.endsWith(".js")
                            || cleanPath.endsWith(".woff2")) {
                        return super.shouldInterceptRequest(view, request);
                    }

                    boolean isHls = cleanPath.endsWith(".m3u8") || low.contains(".m3u8")
                            || low.contains("hls_playlist") || low.contains("manifest.googlevideo.com")
                            || low.contains("playback.live-video.net") || low.contains("usher.ttvnw.net")
                            || low.contains("stream.kick.com");
                    boolean isDash = cleanPath.endsWith(".mpd") || low.contains(".mpd") || low.contains("manifest/dash");
                    boolean isFlv = cleanPath.endsWith(".flv") || low.contains("pull-flv") || (low.contains("tiktokcdn") && low.contains(".flv"));
                    boolean isYtVid = low.contains("googlevideo.com/videoplayback");
                    boolean isDirect = cleanPath.endsWith(".mp4") || cleanPath.endsWith(".webm")
                            || cleanPath.endsWith(".aac") || cleanPath.endsWith(".m4a") || cleanPath.endsWith(".mp3")
                            || low.contains("mime=video") || low.contains("mime=audio");

                    if (isHls || isDash || isFlv || isYtVid || isDirect) {
                        Map<String, String> hdrs = request.getRequestHeaders();
                        String referer = hdrs != null && hdrs.get("Referer") != null ? hdrs.get("Referer") : "";
                        String ua = hdrs != null && hdrs.get("User-Agent") != null ? hdrs.get("User-Agent") : cleanUa;
                        String type = isHls ? "HLS (.m3u8)"
                                : isDash ? "DASH (.mpd)"
                                : isFlv ? "FLV Live"
                                : isYtVid ? "YouTube Stream"
                                : (cleanPath.endsWith(".mp3") || cleanPath.endsWith(".aac") || cleanPath.endsWith(".m4a") || low.contains("mime=audio")) ? "Audio"
                                : "Video";
                        recordSniffedUrl(u, type, referer, ua);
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
        snifferStatusText.setText("Web Sniffer • Putar video lalu tekan Scan / Selesai");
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
