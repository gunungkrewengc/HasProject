package com.hasproject.app;

import android.annotation.SuppressLint;
import android.app.Activity;
import android.content.ContentResolver;
import android.content.ContentValues;
import android.content.Intent;
import android.content.pm.ActivityInfo;
import android.database.Cursor;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Color;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.provider.MediaStore;
import android.provider.OpenableColumns;
import android.util.Base64;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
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

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

public class MainActivity extends Activity {
    private static final int REQ_PICK_TEXT_FILE = 9415;

    private final class TextFilePickerBridge {
        @JavascriptInterface
        public void pick() {
            runOnUiThread(() -> {
                try {
                    Intent it = new Intent(Intent.ACTION_OPEN_DOCUMENT);
                    it.addCategory(Intent.CATEGORY_OPENABLE);
                    it.setType("*/*");
                    startActivityForResult(Intent.createChooser(it, "Pilih File Cookie (.txt / .json)"), REQ_PICK_TEXT_FILE);
                } catch (Exception e) {
                    try {
                        Intent it2 = new Intent(Intent.ACTION_GET_CONTENT);
                        it2.addCategory(Intent.CATEGORY_OPENABLE);
                        it2.setType("*/*");
                        startActivityForResult(Intent.createChooser(it2, "Pilih File Cookie (.txt / .json)"), REQ_PICK_TEXT_FILE);
                    } catch (Exception e2) {
                        deliverPickedTextFileJson("{\"ok\":false,\"error\":\"Gagal membuka pemilih file\"}");
                    }
                }
            });
        }
    }

    private void deliverPickedTextFileJson(final String jsonStr) {
        runOnUiThread(() -> {
            if (appWebView != null) {
                appWebView.evaluateJavascript("window.__hsOnPickedTextFile && window.__hsOnPickedTextFile(" + JSONObject.quote(jsonStr) + ");", null);
            }
        });
    }

    private android.webkit.ValueCallback<android.net.Uri[]> hsCookieFileCb;

    private static final int REQ_PICK_MEDIA = 4101;
    private static final int REQ_CREATE_LOG_DOC = 4102;

    private WebView appWebView;
    private LinearLayout snifferOverlay;
    private WebView snifferWebView;
    private TextView snifferStatusText;
    private final Map<String, JSONObject> sniffedMap = new LinkedHashMap<>();
    private String snifferUa = "";
    private boolean isCanvasFullscreen = false;

    private String pendingPickCbId = null;
    private String pendingPickKind = "image";
    private String pendingSaveCbId = null;
    private String pendingSaveContent = null;

    // v5.1 Sniffer hook: detects extensionless #EXTM3U / <MPD proxies on ANY domain!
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
            "        p.then(function(r){" +
            "          try{" +
            "            var ct = (r.headers && r.headers.get('content-type') || '').toLowerCase();" +
            "            if(ct.indexOf('mpegurl') > -1){ report(r.url || u, 'HLS Proxy (#EXTM3U)'); return; }" +
            "            if(ct.indexOf('dash+xml') > -1){ report(r.url || u, 'DASH Proxy'); return; }" +
            "            if(ct.indexOf('text') > -1 || ct.indexOf('json') > -1 || ct === ''){" +
            "              r.clone().text().then(function(txt){" +
            "                if(!txt) return;" +
            "                var tr = txt.trim();" +
            "                if(tr.indexOf('#EXTM3U') === 0) report(r.url || u, 'HLS Proxy (#EXTM3U)');" +
            "                else if(tr.indexOf('<MPD') > -1 && tr.indexOf('<MPD') < 300) report(r.url || u, 'DASH Proxy');" +
            "                else if(u && (u.indexOf('kick.com/api') > -1 || u.indexOf('youtubei/v1/player') > -1 || u.indexOf('api-live') > -1)){" +
            "                  var m1 = txt.match(/https?:\\\\?\\/\\\\?\\/[^\"'\\s<>]+?(?:\\.m3u8|hls_playlist|live-video\\.net)[^\"'\\s<>]*/gi);" +
            "                  if(m1) m1.forEach(function(x){ report(x.replace(/\\\\\\//g,'/'), 'HLS (.m3u8)'); });" +
            "                }" +
            "              }).catch(function(){});" +
            "            }" +
            "          }catch(e){}" +
            "        }).catch(function(){});" +
            "        return p;" +
            "      };" +
            "    }" +
            "    var origOpen = XMLHttpRequest.prototype.open;" +
            "    XMLHttpRequest.prototype.open = function(m, u){" +
            "      this.__hpUrl = u;" +
            "      checkUrl(u);" +
            "      this.addEventListener('load', function(){" +
            "        try{" +
            "          if(this.responseType === '' || this.responseType === 'text'){" +
            "            var t = (this.responseText || '').slice(0, 64).trim();" +
            "            if(t.indexOf('#EXTM3U') === 0) report(this.responseURL || this.__hpUrl, 'HLS Proxy (#EXTM3U)');" +
            "            else if(t.indexOf('<MPD') === 0) report(this.responseURL || this.__hpUrl, 'DASH Proxy');" +
            "          }" +
            "        }catch(e){}" +
            "      });" +
            "      return origOpen.apply(this, arguments);" +
            "    };" +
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

        appWebView = new WebView(this);
        appWebView.setBackgroundColor(Color.parseColor("#090D16"));
        WebSettings ws = appWebView.getSettings();
        ws.setJavaScriptEnabled(true);
        ws.setCacheMode(WebSettings.LOAD_NO_CACHE);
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
        appWebView.addJavascriptInterface(new TextFilePickerBridge(), "HasTextPicker");
        appWebView.setWebChromeClient(new WebChromeClient() {
            @Override
            public boolean onShowFileChooser(android.webkit.WebView vw, android.webkit.ValueCallback<android.net.Uri[]> cb, FileChooserParams fcp) {
                if (hsCookieFileCb != null) { hsCookieFileCb.onReceiveValue(null); hsCookieFileCb = null; }
                hsCookieFileCb = cb;
                try {
                    android.content.Intent it = new android.content.Intent(android.content.Intent.ACTION_GET_CONTENT);
                    it.addCategory(android.content.Intent.CATEGORY_OPENABLE);
                    it.setType("*/*");
                    startActivityForResult(android.content.Intent.createChooser(it, "Pilih File"), 9412);
                    return true;
                } catch (Exception e) {
                    hsCookieFileCb = null;
                    return false;
                }
            }
        });
        appWebView.addJavascriptInterface(new HasNativeBridge(this), "HasNative");

        root.addView(appWebView, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        snifferOverlay = buildSnifferOverlay();
        snifferOverlay.setVisibility(View.GONE);
        root.addView(snifferOverlay, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        setContentView(root);
        appWebView.loadUrl("https://appassets.androidplatform.net/assets/www/index.html");
    }

    // =========================================================================
    // FULLSCREEN LANDSCAPE CANVAS CONTROLLER (API 26 - 34)
    // =========================================================================
    public void setCanvasFullscreen(final boolean enabled) {
        runOnUiThread(() -> {
            isCanvasFullscreen = enabled;
            try {
                if (enabled) {
                    setRequestedOrientation(ActivityInfo.SCREEN_ORIENTATION_SENSOR_LANDSCAPE);
                    if (Build.VERSION.SDK_INT >= 30) {
                        WindowInsetsController wic = getWindow().getInsetsController();
                        if (wic != null) {
                            wic.hide(WindowInsets.Type.statusBars() | WindowInsets.Type.navigationBars());
                            wic.setSystemBarsBehavior(WindowInsetsController.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE);
                        }
                    } else {
                        getWindow().getDecorView().setSystemUiVisibility(
                                View.SYSTEM_UI_FLAG_IMMERSIVE_STICKY
                                | View.SYSTEM_UI_FLAG_FULLSCREEN
                                | View.SYSTEM_UI_FLAG_HIDE_NAVIGATION
                                | View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN
                                | View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION
                                | View.SYSTEM_UI_FLAG_LAYOUT_STABLE);
                    }
                } else {
                    setRequestedOrientation(ActivityInfo.SCREEN_ORIENTATION_UNSPECIFIED);
                    if (Build.VERSION.SDK_INT >= 30) {
                        WindowInsetsController wic = getWindow().getInsetsController();
                        if (wic != null) {
                            wic.show(WindowInsets.Type.statusBars() | WindowInsets.Type.navigationBars());
                        }
                    } else {
                        getWindow().getDecorView().setSystemUiVisibility(View.SYSTEM_UI_FLAG_VISIBLE);
                    }
                }
            } catch (Exception ignored) {}
        });
    }

    // =========================================================================
    // NATIVE FILE PICKER (GALLERY IMAGE/GIF & .TXT IMPORT) + DOWNLOAD SAVER
    // =========================================================================
    public File getAssetsStoreDir() {
        File dir = new File(getFilesDir(), "hasstudio_assets");
        if (!dir.exists()) dir.mkdirs();
        return dir;
    }

    public void launchMediaPicker(final String cbId, final String kind) {
        runOnUiThread(() -> {
            pendingPickCbId = cbId;
            pendingPickKind = kind != null ? kind : "image";
            try {
                Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
                intent.addCategory(Intent.CATEGORY_OPENABLE);
                if ("text".equals(pendingPickKind)) {
                    intent.setType("text/*");
                } else {
                    intent.setType("image/*");
                }
                startActivityForResult(intent, REQ_PICK_MEDIA);
            } catch (Exception e) {
                JSONObject err = new JSONObject();
                try { err.put("ok", false); err.put("error", "Gagal membuka pemilih file: " + e.getMessage()); } catch (Exception ignored) {}
                deliverJsCallback(cbId, err.toString());
                pendingPickCbId = null;
            }
        });
    }

    public JSONObject saveTextToDownloadsSync(String filename, String content) {
        JSONObject res = new JSONObject();
        String safeName = (filename == null || filename.trim().isEmpty()) ? "hasstudio-log.txt" : filename.replaceAll("[^A-Za-z0-9._-]", "_");
        if (!safeName.endsWith(".txt")) safeName += ".txt";
        byte[] data = (content != null ? content : "").getBytes(StandardCharsets.UTF_8);
        try {
            if (Build.VERSION.SDK_INT >= 29) {
                ContentValues cv = new ContentValues();
                cv.put(MediaStore.Downloads.DISPLAY_NAME, safeName);
                cv.put(MediaStore.Downloads.MIME_TYPE, "text/plain");
                cv.put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS + "/HasStudio");
                ContentResolver cr = getContentResolver();
                Uri uri = cr.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, cv);
                if (uri == null) throw new Exception("MediaStore gagal membuat file");
                try (OutputStream os = cr.openOutputStream(uri)) {
                    if (os == null) throw new Exception("OutputStream null");
                    os.write(data);
                }
                res.put("ok", true);
                res.put("path", "Download/HasStudio/" + safeName);
                return res;
            } else {
                res.put("ok", false);
                res.put("needsPicker", true);
                res.put("filename", safeName);
                return res;
            }
        } catch (Exception e) {
            try {
                res.put("ok", false);
                res.put("error", e.getMessage());
            } catch (Exception ignored) {}
            return res;
        }
    }

    public void launchSaveDocumentFallback(final String cbId, final String filename, final String content) {
        runOnUiThread(() -> {
            pendingSaveCbId = cbId;
            pendingSaveContent = content != null ? content : "";
            try {
                Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT);
                intent.addCategory(Intent.CATEGORY_OPENABLE);
                intent.setType("text/plain");
                intent.putExtra(Intent.EXTRA_TITLE, filename);
                startActivityForResult(intent, REQ_CREATE_LOG_DOC);
            } catch (Exception e) {
                JSONObject err = new JSONObject();
                try { err.put("ok", false); err.put("error", e.getMessage()); } catch (Exception ignored) {}
                deliverJsCallback(cbId, err.toString());
                pendingSaveCbId = null;
                pendingSaveContent = null;
            }
        });
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        if (requestCode == REQ_PICK_TEXT_FILE) {
            if (resultCode != RESULT_OK || data == null || data.getData() == null) {
                deliverPickedTextFileJson("{\"ok\":false,\"cancelled\":true}");
                return;
            }
            final Uri uri = data.getData();
            new Thread(() -> {
                JSONObject res = new JSONObject();
                try (java.io.InputStream is = getContentResolver().openInputStream(uri)) {
                    if (is == null) throw new Exception("Tidak bisa membuka file yang dipilih");
                    java.io.ByteArrayOutputStream baos = new java.io.ByteArrayOutputStream();
                    byte[] buf = new byte[4096];
                    int rd, tot = 0;
                    while ((rd = is.read(buf)) > 0) {
                        baos.write(buf, 0, rd);
                        tot += rd;
                        if (tot > 524288) break;
                    }
                    res.put("ok", true);
                    res.put("name", getDisplayName(uri));
                    res.put("text", baos.toString("UTF-8"));
                } catch (Exception e) {
                    try { res.put("ok", false); res.put("error", e.getMessage() != null ? e.getMessage() : e.toString()); } catch (Exception ignored) {}
                }
                deliverPickedTextFileJson(res.toString());
            }).start();
            return;
        }

        if (requestCode == 9412 && hsCookieFileCb != null) {
            android.net.Uri[] resUris = (resultCode == android.app.Activity.RESULT_OK && data != null && data.getData() != null)
                    ? new android.net.Uri[]{ data.getData() } : null;
            hsCookieFileCb.onReceiveValue(resUris);
            hsCookieFileCb = null;
            return;
        }

        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_PICK_MEDIA) {
            final String cbId = pendingPickCbId;
            final String kind = pendingPickKind;
            pendingPickCbId = null;
            if (cbId == null) return;
            if (resultCode != RESULT_OK || data == null || data.getData() == null) {
                deliverJsCallback(cbId, "{\"ok\":false,\"cancelled\":true}");
                return;
            }
            final Uri uri = data.getData();
            new Thread(() -> handlePickedUri(cbId, kind, uri)).start();
        } else if (requestCode == REQ_CREATE_LOG_DOC) {
            final String cbId = pendingSaveCbId;
            final String content = pendingSaveContent;
            pendingSaveCbId = null;
            pendingSaveContent = null;
            if (cbId == null) return;
            if (resultCode != RESULT_OK || data == null || data.getData() == null) {
                deliverJsCallback(cbId, "{\"ok\":false,\"cancelled\":true}");
                return;
            }
            final Uri uri = data.getData();
            new Thread(() -> {
                JSONObject res = new JSONObject();
                try (OutputStream os = getContentResolver().openOutputStream(uri)) {
                    if (os == null) throw new Exception("Gagal membuka tujuan penyimpanan");
                    os.write((content != null ? content : "").getBytes(StandardCharsets.UTF_8));
                    res.put("ok", true);
                    res.put("path", getDisplayName(uri));
                } catch (Exception e) {
                    try { res.put("ok", false); res.put("error", e.getMessage()); } catch (Exception ignored) {}
                }
                deliverJsCallback(cbId, res.toString());
            }).start();
        }
    }

    private String getDisplayName(Uri uri) {
        try (Cursor c = getContentResolver().query(uri, null, null, null, null)) {
            if (c != null && c.moveToFirst()) {
                int idx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                if (idx >= 0) return c.getString(idx);
            }
        } catch (Exception ignored) {}
        return "file";
    }

    private void handlePickedUri(String cbId, String kind, Uri uri) {
        JSONObject res = new JSONObject();
        try {
            String name = getDisplayName(uri);
            String mime = getContentResolver().getType(uri);
            if (mime == null) mime = "";
            byte[] raw;
            try (InputStream is = getContentResolver().openInputStream(uri)) {
                if (is == null) throw new Exception("Tidak bisa membaca file");
                ByteArrayOutputStream baos = new ByteArrayOutputStream();
                byte[] buf = new byte[8192];
                int n;
                int total = 0;
                int maxRead = "text".equals(kind) ? 512000 : 12 * 1024 * 1024;
                while ((n = is.read(buf)) != -1) {
                    total += n;
                    if (total > maxRead) throw new Exception("Ukuran file terlalu besar (maks " + (maxRead / 1048576) + " MB)");
                    baos.write(buf, 0, n);
                }
                raw = baos.toByteArray();
            }

            if ("text".equals(kind)) {
                String txt = new String(raw, StandardCharsets.UTF_8).replace("\uFEFF", "").trim();
                res.put("ok", true);
                res.put("name", name);
                res.put("text", txt);
                deliverJsCallback(cbId, res.toString());
                return;
            }

            // Detect animated GIF / WebP / APNG
            boolean isGif = raw.length >= 6 && raw[0] == 'G' && raw[1] == 'I' && raw[2] == 'F';
            boolean isWebpAnim = raw.length >= 30 && raw[0] == 'R' && raw[1] == 'I' && raw[2] == 'F' && raw[3] == 'F'
                    && new String(raw, 0, Math.min(raw.length, 64), StandardCharsets.ISO_8859_1).contains("ANIM");
            boolean isApng = raw.length >= 64 && (raw[0] & 0xFF) == 0x89 && raw[1] == 'P' && raw[2] == 'N' && raw[3] == 'G'
                    && new String(raw, 0, Math.min(raw.length, 512), StandardCharsets.ISO_8859_1).contains("acTL");
            boolean isAnimated = isGif || isWebpAnim || isApng;

            byte[] finalBytes;
            int outW = 0, outH = 0;
            String previewMime = "image/jpeg";

            if (isAnimated) {
                if (raw.length > 4 * 1024 * 1024) {
                    throw new Exception("GIF/Animasi lokal melebihi batas aman 4 MB (" + String.format(Locale.US, "%.1f", raw.length / 1048576.0) + " MB). Gunakan Link URL atau kompres dulu.");
                }
                finalBytes = raw;
                BitmapFactory.Options opts = new BitmapFactory.Options();
                opts.inJustDecodeBounds = true;
                BitmapFactory.decodeByteArray(raw, 0, raw.length, opts);
                outW = Math.max(0, opts.outWidth);
                outH = Math.max(0, opts.outHeight);
                previewMime = isGif ? "image/gif" : (isWebpAnim ? "image/webp" : "image/png");
            } else {
                // Static image: compress in Java (max 1920x1080) preserving PNG transparency if present
                BitmapFactory.Options bounds = new BitmapFactory.Options();
                bounds.inJustDecodeBounds = true;
                BitmapFactory.decodeByteArray(raw, 0, raw.length, bounds);
                int sample = 1;
                while ((bounds.outWidth / sample) > 2560 || (bounds.outHeight / sample) > 2560) {
                    sample *= 2;
                }
                BitmapFactory.Options decOpts = new BitmapFactory.Options();
                decOpts.inSampleSize = sample;
                Bitmap bmp = BitmapFactory.decodeByteArray(raw, 0, raw.length, decOpts);
                if (bmp == null) throw new Exception("Format gambar tidak didukung Android (gunakan Link URL untuk HEIC/AVIF).");

                int bw = bmp.getWidth(), bh = bmp.getHeight();
                double scale = Math.min(1.0, Math.min(1920.0 / Math.max(1, bw), 1080.0 / Math.max(1, bh)));
                if (scale < 0.99) {
                    int nw = Math.max(2, (int) Math.round(bw * scale));
                    int nh = Math.max(2, (int) Math.round(bh * scale));
                    Bitmap scaled = Bitmap.createScaledBitmap(bmp, nw, nh, true);
                    if (scaled != bmp) bmp.recycle();
                    bmp = scaled;
                }
                outW = bmp.getWidth();
                outH = bmp.getHeight();

                boolean hasAlpha = bmp.hasAlpha() && (mime.contains("png") || mime.contains("webp") || name.toLowerCase(Locale.ROOT).endsWith(".png") || name.toLowerCase(Locale.ROOT).endsWith(".webp"));
                ByteArrayOutputStream outBaos = new ByteArrayOutputStream();
                if (hasAlpha) {
                    bmp.compress(Bitmap.CompressFormat.PNG, 90, outBaos);
                    previewMime = "image/png";
                    // If PNG still > 900KB, downscale to max 1280px
                    if (outBaos.size() > 900 * 1024 && Math.max(outW, outH) > 1280) {
                        outBaos.reset();
                        double sc2 = 1280.0 / Math.max(outW, outH);
                        Bitmap s2 = Bitmap.createScaledBitmap(bmp, Math.max(2, (int) (outW * sc2)), Math.max(2, (int) (outH * sc2)), true);
                        s2.compress(Bitmap.CompressFormat.PNG, 90, outBaos);
                        outW = s2.getWidth(); outH = s2.getHeight();
                        if (s2 != bmp) s2.recycle();
                    }
                } else {
                    bmp.compress(Bitmap.CompressFormat.JPEG, 84, outBaos);
                    previewMime = "image/jpeg";
                }
                finalBytes = outBaos.toByteArray();
                bmp.recycle();
            }

            // Store binary safely in filesDir/hasstudio_assets/<assetId>.bin (keeps localStorage tiny!)
            String assetId = "ast_" + Long.toString(System.currentTimeMillis(), 36) + "_" + (int) (Math.random() * 999);
            File dest = new File(getAssetsStoreDir(), assetId + ".bin");
            try (FileOutputStream fos = new FileOutputStream(dest)) {
                fos.write(finalBytes);
            }

            // Build lightweight preview DataURL (for GIF < 1.8MB show animated directly, else 320px thumb)
            String previewDataUrl;
            if (isAnimated && finalBytes.length <= 1800 * 1024) {
                previewDataUrl = "data:" + previewMime + ";base64," + Base64.encodeToString(finalBytes, Base64.NO_WRAP);
            } else {
                Bitmap tb = BitmapFactory.decodeByteArray(finalBytes, 0, finalBytes.length);
                if (tb != null) {
                    double sc = Math.min(1.0, 360.0 / Math.max(1, Math.max(tb.getWidth(), tb.getHeight())));
                    Bitmap sm = Bitmap.createScaledBitmap(tb, Math.max(2, (int) (tb.getWidth() * sc)), Math.max(2, (int) (tb.getHeight() * sc)), true);
                    ByteArrayOutputStream tbaos = new ByteArrayOutputStream();
                    if ("image/png".equals(previewMime)) {
                        sm.compress(Bitmap.CompressFormat.PNG, 85, tbaos);
                        previewDataUrl = "data:image/png;base64," + Base64.encodeToString(tbaos.toByteArray(), Base64.NO_WRAP);
                    } else {
                        sm.compress(Bitmap.CompressFormat.JPEG, 68, tbaos);
                        previewDataUrl = "data:image/jpeg;base64," + Base64.encodeToString(tbaos.toByteArray(), Base64.NO_WRAP);
                    }
                    if (sm != tb) sm.recycle();
                    tb.recycle();
                } else {
                    previewDataUrl = "";
                }
            }

            res.put("ok", true);
            res.put("assetId", assetId);
            res.put("name", name);
            res.put("mime", previewMime);
            res.put("sizeBytes", finalBytes.length);
            res.put("width", outW);
            res.put("height", outH);
            res.put("isAnimated", isAnimated);
            res.put("previewDataUrl", previewDataUrl);
        } catch (Exception e) {
            try { res.put("ok", false); res.put("error", e.getMessage()); } catch (Exception ignored) {}
        }
        deliverJsCallback(cbId, res.toString());
    }

    // =========================================================================
    // EMBEDDED WEB SNIFFER OVERLAY
    // =========================================================================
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
        bar.addView(snifferStatusText, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        Button scanBtn = new Button(this);
        scanBtn.setText("Scan");
        scanBtn.setAllCaps(false);
        scanBtn.setTextColor(Color.parseColor("#22D3EE"));
        scanBtn.setBackgroundColor(Color.parseColor("#1E293B"));
        LinearLayout.LayoutParams scanLp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, dp(36));
        scanLp.setMargins(dp(4), 0, dp(6), 0);
        scanBtn.setLayoutParams(scanLp);
        scanBtn.setOnClickListener(v -> {
            if (snifferWebView != null) snifferWebView.evaluateJavascript(SNIFFER_INJECT_JS, null);
        });
        bar.addView(scanBtn);

        Button closeBtn = new Button(this);
        closeBtn.setText("Selesai");
        closeBtn.setAllCaps(false);
        closeBtn.setTextColor(Color.WHITE);
        closeBtn.setBackgroundColor(Color.parseColor("#0891B2"));
        closeBtn.setLayoutParams(new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, dp(36)));
        closeBtn.setOnClickListener(v -> closeSnifferOverlay());
        bar.addView(closeBtn);

        box.addView(bar, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        snifferWebView = new WebView(this);
        WebSettings sws = snifferWebView.getSettings();
        sws.setJavaScriptEnabled(true);
        sws.setDomStorageEnabled(true);
        sws.setDatabaseEnabled(true);
        sws.setMediaPlaybackRequiresUserGesture(false);
        sws.setMixedContentMode(WebSettings.MIXED_CONTENT_ALWAYS_ALLOW);
        String cleanUa = sws.getUserAgentString().replace("; wv", "").replace("Version/4.0 ", "");
        snifferUa = cleanUa;
        String _hsDesktopUa = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
        sws.setUserAgentString(_hsDesktopUa);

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
                        String type = isHls ? "HLS (.m3u8)" : isDash ? "DASH (.mpd)" : isFlv ? "FLV Live" : isYtVid ? "YouTube Stream"
                                : (cleanPath.endsWith(".mp3") || cleanPath.endsWith(".aac") || cleanPath.endsWith(".m4a") || low.contains("mime=audio")) ? "Audio" : "Video";
                        recordSniffedUrl(u, type, referer, ua);
                    }
                } catch (Exception ignored) {}
                return super.shouldInterceptRequest(view, request);
            }
        });
        snifferWebView.setWebChromeClient(new WebChromeClient());
        box.addView(snifferWebView, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
        return box;
    }

    public void openSnifferOverlay(String url) {
        if (url == null || url.trim().isEmpty()) return;
        String target = url.trim();
        if (!target.startsWith("http://") && !target.startsWith("https://")) target = "https://" + target;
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
        synchronized (sniffedMap) { sniffedMap.clear(); }
    }

    public String getSniffedItemsJson() {
        JSONArray arr = new JSONArray();
        synchronized (sniffedMap) {
            List<JSONObject> list = new ArrayList<>(sniffedMap.values());
            for (int i = list.size() - 1; i >= 0; i--) arr.put(list.get(i));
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
            if (appWebView != null) appWebView.evaluateJavascript(js, null);
        });
    }

    private int dp(int v) {
        return Math.round(TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v, getResources().getDisplayMetrics()));
    }

    @Override
    public void onBackPressed() {
        if (snifferOverlay != null && snifferOverlay.getVisibility() == View.VISIBLE) {
            if (snifferWebView.canGoBack()) snifferWebView.goBack();
            else closeSnifferOverlay();
            return;
        }
        if (isCanvasFullscreen) {
            setCanvasFullscreen(false);
            deliverJsEvent("window.__onNativeBack && window.__onNativeBack();");
            return;
        }
        super.onBackPressed();
    }
}
