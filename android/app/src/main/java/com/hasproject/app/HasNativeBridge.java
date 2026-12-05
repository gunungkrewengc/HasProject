package com.hasproject.app;

import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.content.SharedPreferences;
import android.graphics.Bitmap;
import android.media.MediaMetadataRetriever;
import android.os.Build;
import android.util.Base64;
import android.webkit.JavascriptInterface;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

public class HasNativeBridge {
    private static final String CHROME_UA = "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Mobile Safari/537.36";
    private static final String DESKTOP_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36";

    private final MainActivity activity;
    private final SharedPreferences prefs;
    private final ExecutorService executor = Executors.newCachedThreadPool();
    private final SecureRandom secureRandom = new SecureRandom();

    public HasNativeBridge(MainActivity activity) {
        this.activity = activity;
        this.prefs = activity.getSharedPreferences("hasproject_prefs", Context.MODE_PRIVATE);
    }

    @JavascriptInterface
    public boolean isNative() {
        return true;
    }

    @JavascriptInterface
    public void savePref(String key, String value) {
        prefs.edit().putString(key, value).apply();
    }

    @JavascriptInterface
    public String loadPref(String key) {
        return prefs.getString(key, "");
    }

    /**
     * AES-256-GCM encryption matching scripts/watchdog.py byte-for-byte:
     * base64( 0x01 || salt(16) || iv(12) || ciphertext+tag(16) )
     */
    @JavascriptInterface
    public String encryptAesGcm(String plaintext, String secret) {
        try {
            byte[] salt = new byte[16];
            byte[] iv = new byte[12];
            secureRandom.nextBytes(salt);
            secureRandom.nextBytes(iv);

            PBEKeySpec spec = new PBEKeySpec(secret.toCharArray(), salt, 100000, 256);
            SecretKeyFactory skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            byte[] keyBytes = skf.generateSecret(spec).getEncoded();
            SecretKeySpec keySpec = new SecretKeySpec(keyBytes, "AES");

            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, keySpec, new GCMParameterSpec(128, iv));
            byte[] ct = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));

            byte[] out = new byte[1 + 16 + 12 + ct.length];
            out[0] = 0x01;
            System.arraycopy(salt, 0, out, 1, 16);
            System.arraycopy(iv, 0, out, 17, 12);
            System.arraycopy(ct, 0, out, 29, ct.length);
            return Base64.encodeToString(out, Base64.NO_WRAP);
        } catch (Exception e) {
            return "ERR:" + e.getMessage();
        }
    }

    @JavascriptInterface
    public String decryptAesGcm(String b64Payload, String secret) {
        try {
            byte[] raw = Base64.decode(b64Payload.trim(), Base64.DEFAULT);
            if (raw.length < 45 || raw[0] != 0x01) {
                return "ERR:Invalid payload";
            }
            byte[] salt = new byte[16];
            byte[] iv = new byte[12];
            byte[] ct = new byte[raw.length - 29];
            System.arraycopy(raw, 1, salt, 0, 16);
            System.arraycopy(raw, 17, iv, 0, 12);
            System.arraycopy(raw, 29, ct, 0, ct.length);

            PBEKeySpec spec = new PBEKeySpec(secret.toCharArray(), salt, 100000, 256);
            SecretKeyFactory skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            byte[] keyBytes = skf.generateSecret(spec).getEncoded();
            SecretKeySpec keySpec = new SecretKeySpec(keyBytes, "AES");

            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, keySpec, new GCMParameterSpec(128, iv));
            byte[] plain = cipher.doFinal(ct);
            return new String(plain, StandardCharsets.UTF_8);
        } catch (Exception e) {
            return "ERR:" + e.getMessage();
        }
    }

    @JavascriptInterface
    public void httpRequestAsync(final String cbId, final String method, final String urlStr, final String headersJson, final String body) {
        executor.execute(() -> {
            JSONObject res = new JSONObject();
            HttpURLConnection conn = null;
            try {
                URL url = new URL(urlStr);
                conn = (HttpURLConnection) url.openConnection();
                try {
                    conn.setRequestMethod(method);
                } catch (java.net.ProtocolException pe) {
                    if ("PATCH".equalsIgnoreCase(method)) {
                        conn.setRequestMethod("POST");
                        conn.setRequestProperty("X-HTTP-Method-Override", "PATCH");
                    } else {
                        throw pe;
                    }
                }
                conn.setConnectTimeout(15000);
                conn.setReadTimeout(20000);
                conn.setInstanceFollowRedirects(true);

                if (headersJson != null && !headersJson.isEmpty()) {
                    JSONObject hj = new JSONObject(headersJson);
                    Iterator<String> it = hj.keys();
                    while (it.hasNext()) {
                        String k = it.next();
                        String v = hj.optString(k, "");
                        if (!v.isEmpty()) conn.setRequestProperty(k, v);
                    }
                }

                if (body != null && !body.isEmpty() && ("POST".equalsIgnoreCase(method) || "PATCH".equalsIgnoreCase(method) || "PUT".equalsIgnoreCase(method))) {
                    conn.setDoOutput(true);
                    byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
                    try (OutputStream os = conn.getOutputStream()) {
                        os.write(bytes);
                    }
                }

                int code = conn.getResponseCode();
                InputStream is = (code >= 200 && code < 400) ? conn.getInputStream() : conn.getErrorStream();
                ByteArrayOutputStream baos = new ByteArrayOutputStream();
                if (is != null) {
                    byte[] buf = new byte[8192];
                    int n;
                    int total = 0;
                    while ((n = is.read(buf)) != -1 && total < 1048576) {
                        baos.write(buf, 0, n);
                        total += n;
                    }
                    is.close();
                }
                res.put("ok", code >= 200 && code < 300);
                res.put("status", code);
                res.put("text", baos.toString("UTF-8"));
            } catch (Exception e) {
                try {
                    res.put("ok", false);
                    res.put("status", 0);
                    res.put("error", e.getMessage());
                } catch (Exception ignored) {}
            } finally {
                if (conn != null) conn.disconnect();
            }
            activity.deliverJsCallback(cbId, res.toString());
        });
    }

    /**
     * CORS-free lightweight media probe: reads dimensions, duration, and extracts 1 low-res still frame
     */
    @JavascriptInterface
    public void probeMediaAsync(final String cbId, final String rawUrl, final String headersJson) {
        executor.execute(() -> {
            JSONObject res = new JSONObject();
            MediaMetadataRetriever mmr = new MediaMetadataRetriever();
            try {
                String url = normalizeCloudUrl(rawUrl);
                Map<String, String> headers = new HashMap<>();
                headers.put("User-Agent", CHROME_UA);
                if (headersJson != null && !headersJson.isEmpty()) {
                    JSONObject hj = new JSONObject(headersJson);
                    if (!hj.optString("referer", "").isEmpty()) headers.put("Referer", hj.optString("referer"));
                    if (!hj.optString("userAgent", "").isEmpty()) headers.put("User-Agent", hj.optString("userAgent"));
                    if (!hj.optString("cookie", "").isEmpty()) headers.put("Cookie", hj.optString("cookie"));
                }

                mmr.setDataSource(url, headers);
                String wStr = mmr.extractMetadata(MediaMetadataRetriever.METADATA_KEY_VIDEO_WIDTH);
                String hStr = mmr.extractMetadata(MediaMetadataRetriever.METADATA_KEY_VIDEO_HEIGHT);
                String rotStr = mmr.extractMetadata(MediaMetadataRetriever.METADATA_KEY_VIDEO_ROTATION);
                String durStr = mmr.extractMetadata(MediaMetadataRetriever.METADATA_KEY_DURATION);

                int w = wStr != null ? Integer.parseInt(wStr) : 0;
                int h = hStr != null ? Integer.parseInt(hStr) : 0;
                int rot = rotStr != null ? Integer.parseInt(rotStr) : 0;
                if (rot == 90 || rot == 270) {
                    int tmp = w; w = h; h = tmp;
                }
                long durMs = durStr != null ? Long.parseLong(durStr) : 0;

                Bitmap bmp = null;
                try {
                    if (Build.VERSION.SDK_INT >= 27) {
                        bmp = mmr.getScaledFrameAtTime(1000000L, MediaMetadataRetriever.OPTION_CLOSEST_SYNC, 320, 180);
                    }
                    if (bmp == null) {
                        Bitmap rawBmp = mmr.getFrameAtTime(0L, MediaMetadataRetriever.OPTION_CLOSEST_SYNC);
                        if (rawBmp != null) {
                            int tw = Math.min(320, rawBmp.getWidth());
                            int th = Math.max(1, (int) ((long) rawBmp.getHeight() * tw / Math.max(1, rawBmp.getWidth())));
                            bmp = Bitmap.createScaledBitmap(rawBmp, tw, th, true);
                            if (bmp != rawBmp) rawBmp.recycle();
                        }
                    }
                } catch (Exception ignored) {}

                String frameDataUrl = "";
                if (bmp != null) {
                    if (w == 0 || h == 0) {
                        w = bmp.getWidth();
                        h = bmp.getHeight();
                    }
                    ByteArrayOutputStream baos = new ByteArrayOutputStream();
                    bmp.compress(Bitmap.CompressFormat.JPEG, 55, baos);
                    bmp.recycle();
                    frameDataUrl = "data:image/jpeg;base64," + Base64.encodeToString(baos.toByteArray(), Base64.NO_WRAP);
                }

                res.put("ok", w > 0 && h > 0);
                res.put("width", w);
                res.put("height", h);
                res.put("durationSec", durMs / 1000.0);
                res.put("isLiveHint", durMs <= 0 && (url.contains(".m3u8") || url.contains(".mpd")));
                res.put("frame", frameDataUrl);
            } catch (Exception e) {
                try {
                    res.put("ok", false);
                    res.put("error", e.getMessage());
                } catch (Exception ignored) {}
            } finally {
                try { mmr.release(); } catch (Exception ignored) {}
            }
            activity.deliverJsCallback(cbId, res.toString());
        });
    }

    // =========================================================================
    // UNIVERSAL STREAM & QUALITY EXTRACTOR (YouTube, TikTok, Kick, Twitch, HLS, DASH)
    // =========================================================================
    @JavascriptInterface
    public void extractStreamAsync(final String cbId, final String rawUrl) {
        executor.execute(() -> {
            JSONObject res;
            try {
                String url = rawUrl != null ? rawUrl.trim() : "";
                if (!url.startsWith("http://") && !url.startsWith("https://")) {
                    url = "https://" + url;
                }
                String low = url.toLowerCase(Locale.ROOT);

                if (low.contains("youtube.com") || low.contains("youtu.be")) {
                    res = extractYouTube(url);
                } else if (low.contains("tiktok.com")) {
                    res = extractTikTok(url);
                } else if (low.contains("kick.com")) {
                    res = extractKick(url);
                } else if (low.contains("twitch.tv")) {
                    res = extractTwitch(url);
                } else if (low.contains(".m3u8") || low.contains("hls_playlist")) {
                    res = extractHlsDirect(url, null, "HLS", url, false);
                } else if (low.contains(".mpd")) {
                    res = extractDashDirect(url, null);
                } else {
                    res = extractGenericPage(url);
                }
            } catch (Exception e) {
                res = new JSONObject();
                try {
                    res.put("ok", false);
                    res.put("needsSniffer", true);
                    res.put("error", "Gagal ekstrak: " + e.getMessage());
                } catch (Exception ignored) {}
            }
            activity.deliverJsCallback(cbId, res.toString());
        });
    }

    private static class HttpResp {
        int code;
        String text;
        String finalUrl;
    }

    private HttpResp doHttp(String method, String urlStr, Map<String, String> headers, String body) throws Exception {
        String currentUrl = urlStr;
        HttpURLConnection conn = null;
        for (int hops = 0; hops < 6; hops++) {
            URL u = new URL(currentUrl);
            conn = (HttpURLConnection) u.openConnection();
            conn.setRequestMethod(method);
            conn.setConnectTimeout(15000);
            conn.setReadTimeout(20000);
            conn.setInstanceFollowRedirects(false);
            if (headers != null) {
                for (Map.Entry<String, String> e : headers.entrySet()) {
                    if (e.getValue() != null && !e.getValue().isEmpty()) {
                        conn.setRequestProperty(e.getKey(), e.getValue());
                    }
                }
            }
            if (body != null && "POST".equalsIgnoreCase(method)) {
                conn.setDoOutput(true);
                byte[] b = body.getBytes(StandardCharsets.UTF_8);
                try (OutputStream os = conn.getOutputStream()) {
                    os.write(b);
                }
            }
            int code = conn.getResponseCode();
            if (code == 301 || code == 302 || code == 303 || code == 307 || code == 308) {
                String loc = conn.getHeaderField("Location");
                conn.disconnect();
                if (loc == null || loc.isEmpty()) break;
                currentUrl = new URL(u, loc).toString();
                if (code == 303) { method = "GET"; body = null; }
                continue;
            }
            InputStream is = (code >= 200 && code < 400) ? conn.getInputStream() : conn.getErrorStream();
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            if (is != null) {
                byte[] buf = new byte[8192];
                int n;
                int total = 0;
                while ((n = is.read(buf)) != -1 && total < 2097152) {
                    baos.write(buf, 0, n);
                    total += n;
                }
                is.close();
            }
            conn.disconnect();
            HttpResp resp = new HttpResp();
            resp.code = code;
            resp.text = baos.toString("UTF-8");
            resp.finalUrl = currentUrl;
            return resp;
        }
        HttpResp resp = new HttpResp();
        resp.code = 0;
        resp.text = "";
        resp.finalUrl = currentUrl;
        return resp;
    }

    // ---------- 1. YOUTUBE EXTRACTOR (Innertube VISIONOS -> IOS -> ANDROID -> HTML) ----------
    private JSONObject extractYouTube(String rawUrl) throws Exception {
        JSONObject out = new JSONObject();
        out.put("platform", "YouTube");
        out.put("originalUrl", rawUrl);
        out.put("ipLocked", true);

        String videoId = extractYouTubeId(rawUrl);
        if (videoId == null) {
            out.put("ok", false);
            out.put("needsSniffer", true);
            out.put("error", "Video ID YouTube tidak dikenali dari link ini.");
            return out;
        }

        JSONObject playerJson = null;
        String usedClient = "";

        // Try 3 Innertube clients that return direct hlsManifestUrl / unscrambled URLs
        String[][] clients = new String[][]{
            {"VISIONOS", "0.1", "visionOS", "2.0", "Apple", "RealityDevice14,1", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15"},
            {"IOS", "20.10.4", "iPhone", "18.3.2.22D82", "Apple", "iPhone16,2", "com.google.ios.youtube/20.10.4 (iPhone16,2; U; CPU iOS 18_3_2 like Mac OS X;)"},
            {"ANDROID", "20.10.38", "Android", "14", "Google", "Pixel 8", "com.google.android.youtube/20.10.38 (Linux; U; Android 14) gzip"}
        };

        for (String[] c : clients) {
            try {
                JSONObject clientObj = new JSONObject();
                clientObj.put("clientName", c[0]);
                clientObj.put("clientVersion", c[1]);
                clientObj.put("osName", c[2]);
                clientObj.put("osVersion", c[3]);
                clientObj.put("deviceMake", c[4]);
                clientObj.put("deviceModel", c[5]);
                clientObj.put("hl", "en");
                clientObj.put("gl", "US");
                if ("ANDROID".equals(c[0])) clientObj.put("androidSdkVersion", 34);

                JSONObject ctx = new JSONObject();
                ctx.put("client", clientObj);

                JSONObject reqBody = new JSONObject();
                reqBody.put("videoId", videoId);
                reqBody.put("context", ctx);
                reqBody.put("contentCheckOk", true);
                reqBody.put("racyCheckOk", true);

                Map<String, String> h = new HashMap<>();
                h.put("Content-Type", "application/json");
                h.put("User-Agent", c[6]);
                h.put("Origin", "https://www.youtube.com");

                HttpResp r = doHttp("POST", "https://www.youtube.com/youtubei/v1/player?prettyPrint=false", h, reqBody.toString());
                if (r.code == 200 && r.text != null && !r.text.isEmpty()) {
                    JSONObject pj = new JSONObject(r.text);
                    JSONObject sd = pj.optJSONObject("streamingData");
                    if (sd != null && (sd.has("hlsManifestUrl") || hasDirectFormatUrl(sd))) {
                        playerJson = pj;
                        usedClient = c[0];
                        break;
                    }
                }
            } catch (Exception ignored) {}
        }

        // Fallback 4: Scrape watch HTML for ytInitialPlayerResponse
        if (playerJson == null) {
            try {
                Map<String, String> h = new HashMap<>();
                h.put("User-Agent", DESKTOP_UA);
                h.put("Accept-Language", "en-US,en;q=0.9");
                HttpResp r = doHttp("GET", "https://www.youtube.com/watch?v=" + videoId + "&bpctr=9999999999&has_verified=1", h, null);
                if (r.code == 200 && r.text != null) {
                    String jsonStr = extractJsonObjectAfter(r.text, "ytInitialPlayerResponse");
                    if (jsonStr != null) {
                        JSONObject pj = new JSONObject(jsonStr);
                        if (pj.has("streamingData")) {
                            playerJson = pj;
                            usedClient = "WEB-HTML";
                        }
                    }
                }
            } catch (Exception ignored) {}
        }

        if (playerJson == null || !playerJson.has("streamingData")) {
            out.put("ok", false);
            out.put("needsSniffer", true);
            out.put("error", "YouTube meminta verifikasi/login pada link ini. Coba tekan Web Sniffer di bawah, putar video, lalu tekan Scan.");
            return out;
        }

        JSONObject details = playerJson.optJSONObject("videoDetails");
        String title = details != null ? details.optString("title", "YouTube Video") : "YouTube Video";
        boolean isLive = details != null && (details.optBoolean("isLive", false) || details.optBoolean("isLiveContent", false));
        JSONObject sd = playerJson.getJSONObject("streamingData");

        List<JSONObject> items = new ArrayList<>();
        Set<String> seenKeys = new HashSet<>();

        // A. Parse HLS Manifest (best for YouTube Live & multi-quality HLS)
        String hlsUrl = sd.optString("hlsManifestUrl", "");
        if (!hlsUrl.isEmpty()) {
            Map<String, String> hh = new HashMap<>();
            hh.put("User-Agent", DESKTOP_UA);
            JSONObject hlsRes = extractHlsDirect(hlsUrl, hh, "YouTube", rawUrl, true);
            if (hlsRes.optBoolean("ok", false)) {
                isLive = isLive || hlsRes.optBoolean("isLive", false);
                JSONArray hlsArr = hlsRes.optJSONArray("streams");
                if (hlsArr != null) {
                    for (int i = 0; i < hlsArr.length(); i++) {
                        JSONObject it = hlsArr.getJSONObject(i);
                        it.put("ipLocked", true);
                        it.put("originalUrl", rawUrl);
                        items.add(it);
                        seenKeys.add("hls_" + it.optInt("height", 0) + "_" + it.optInt("fps", 0));
                    }
                }
            } else {
                JSONObject mItem = new JSONObject();
                mItem.put("label", "Master HLS (.m3u8)");
                mItem.put("resolution", "Otomatis");
                mItem.put("height", 0);
                mItem.put("type", "HLS");
                mItem.put("url", hlsUrl);
                mItem.put("audioUrl", "");
                mItem.put("isLive", isLive);
                mItem.put("ipLocked", true);
                mItem.put("originalUrl", rawUrl);
                items.add(mItem);
            }
        }

        // B. Find best adaptive audio track for pairing with video-only formats
        String bestAudioUrl = "";
        int bestAudioBitrate = 0;
        JSONArray adaptive = sd.optJSONArray("adaptiveFormats");
        List<JSONObject> audioOnlyItems = new ArrayList<>();
        if (adaptive != null) {
            for (int i = 0; i < adaptive.length(); i++) {
                JSONObject f = adaptive.getJSONObject(i);
                String u = f.optString("url", "");
                String mime = f.optString("mimeType", "");
                if (u.isEmpty() || !mime.startsWith("audio/")) continue;
                int br = f.optInt("bitrate", 0);
                boolean isM4a = mime.contains("mp4a");
                int score = br + (isM4a ? 100000 : 0);
                if (score > bestAudioBitrate) {
                    bestAudioBitrate = score;
                    bestAudioUrl = u;
                }
                JSONObject aItem = new JSONObject();
                aItem.put("label", "Audio " + (isM4a ? "M4A" : "WebM") + " " + Math.max(64, br / 1000) + "k");
                aItem.put("resolution", "Audio Only");
                aItem.put("height", -1);
                aItem.put("fps", 0);
                aItem.put("bitrateKbps", br / 1000);
                aItem.put("type", isM4a ? "M4A" : "Audio");
                aItem.put("url", u);
                aItem.put("audioUrl", "");
                aItem.put("isLive", isLive);
                aItem.put("ipLocked", true);
                aItem.put("originalUrl", rawUrl);
                audioOnlyItems.add(aItem);
            }
        }

        // C. Muxed formats (video + audio built-in)
        JSONArray formats = sd.optJSONArray("formats");
        if (formats != null) {
            for (int i = 0; i < formats.length(); i++) {
                JSONObject f = formats.getJSONObject(i);
                String u = f.optString("url", "");
                if (u.isEmpty()) continue;
                int w = f.optInt("width", 0);
                int h = f.optInt("height", 0);
                int fps = f.optInt("fps", 30);
                String qLabel = f.optString("qualityLabel", h > 0 ? (h + "p") : "Video");
                String key = "mp4_" + h + "_" + fps;
                if (seenKeys.contains(key)) continue;
                seenKeys.add(key);

                JSONObject item = new JSONObject();
                item.put("label", qLabel + " (MP4 Muxed)");
                item.put("resolution", w > 0 && h > 0 ? (w + "x" + h) : qLabel);
                item.put("height", h);
                item.put("fps", fps);
                item.put("bitrateKbps", f.optInt("bitrate", 0) / 1000);
                item.put("type", "MP4");
                item.put("url", u);
                item.put("audioUrl", "");
                item.put("isLive", isLive);
                item.put("ipLocked", true);
                item.put("originalUrl", rawUrl);
                items.add(item);
            }
        }

        // D. Adaptive video formats (1080p, 720p, etc. auto-paired with best audio)
        if (adaptive != null) {
            for (int i = 0; i < adaptive.length(); i++) {
                JSONObject f = adaptive.getJSONObject(i);
                String u = f.optString("url", "");
                String mime = f.optString("mimeType", "");
                if (u.isEmpty() || !mime.startsWith("video/")) continue;
                int w = f.optInt("width", 0);
                int h = f.optInt("height", 0);
                int fps = f.optInt("fps", 30);
                boolean isAvc = mime.contains("avc1");
                String codecTag = isAvc ? "H.264" : (mime.contains("vp9") ? "VP9" : (mime.contains("av01") ? "AV1" : "Video"));
                String key = "adap_" + h + "_" + fps + "_" + codecTag;
                if (seenKeys.contains(key)) continue;
                seenKeys.add(key);

                JSONObject item = new JSONObject();
                item.put("label", f.optString("qualityLabel", h + "p") + " (" + codecTag + (bestAudioUrl.isEmpty() ? "" : "+Audio") + ")");
                item.put("resolution", w > 0 && h > 0 ? (w + "x" + h) : (h + "p"));
                item.put("height", h);
                item.put("fps", fps);
                item.put("bitrateKbps", f.optInt("bitrate", 0) / 1000);
                item.put("type", codecTag);
                item.put("url", u);
                item.put("audioUrl", bestAudioUrl);
                item.put("isLive", isLive);
                item.put("ipLocked", true);
                item.put("originalUrl", rawUrl);
                items.add(item);
            }
        }

        // Sort highest resolution first, then add top 2 audio-only tracks at end
        Collections.sort(items, (a, b) -> {
            int dh = Integer.compare(b.optInt("height", 0), a.optInt("height", 0));
            if (dh != 0) return dh;
            return Integer.compare(b.optInt("bitrateKbps", 0), a.optInt("bitrateKbps", 0));
        });
        Collections.sort(audioOnlyItems, (a, b) -> Integer.compare(b.optInt("bitrateKbps", 0), a.optInt("bitrateKbps", 0)));
        for (int i = 0; i < Math.min(2, audioOnlyItems.size()); i++) {
            items.add(audioOnlyItems.get(i));
        }

        JSONArray arr = new JSONArray();
        for (JSONObject it : items) arr.put(it);

        out.put("ok", arr.length() > 0);
        out.put("title", title);
        out.put("isLive", isLive);
        out.put("engine", usedClient);
        out.put("streams", arr);
        if (arr.length() == 0) {
            out.put("needsSniffer", true);
            out.put("error", "Stream tidak memiliki URL langsung (terenkripsi/khusus member). Coba lewat Web Sniffer.");
        }
        return out;
    }

    private String extractYouTubeId(String url) {
        Matcher m = Pattern.compile("(?:v=|/live/|/shorts/|youtu\\.be/|/embed/)([A-Za-z0-9_-]{11})").matcher(url);
        return m.find() ? m.group(1) : null;
    }

    private boolean hasDirectFormatUrl(JSONObject sd) {
        JSONArray a1 = sd.optJSONArray("formats");
        if (a1 != null) {
            for (int i = 0; i < a1.length(); i++) {
                JSONObject fo = a1.optJSONObject(i); if (fo != null && !fo.optString("url", "").isEmpty()) return true;
            }
        }
        JSONArray a2 = sd.optJSONArray("adaptiveFormats");
        if (a2 != null) {
            for (int i = 0; i < a2.length(); i++) {
                JSONObject fo = a2.optJSONObject(i); if (fo != null && !fo.optString("url", "").isEmpty()) return true;
            }
        }
        return false;
    }

    // ---------- 2. TIKTOK LIVE & VOD EXTRACTOR ----------
    private JSONObject extractTikTok(String rawUrl) throws Exception {
        JSONObject out = new JSONObject();
        out.put("platform", "TikTok");
        out.put("originalUrl", rawUrl);
        out.put("ipLocked", false);

        Map<String, String> h = new HashMap<>();
        h.put("User-Agent", DESKTOP_UA);
        h.put("Referer", "https://www.tiktok.com/");
        h.put("Accept", "text/html,application/xhtml+xml,application/json,*/*");

        HttpResp pageResp = doHttp("GET", rawUrl, h, null);
        String finalUrl = pageResp.finalUrl != null ? pageResp.finalUrl : rawUrl;
        String html = pageResp.text != null ? pageResp.text : "";

        List<JSONObject> items = new ArrayList<>();
        String title = "TikTok Stream";
        boolean isLive = finalUrl.toLowerCase(Locale.ROOT).contains("/live");

        // Extract @username if present
        Matcher um = Pattern.compile("tiktok\\.com/@([A-Za-z0-9._-]+)").matcher(finalUrl);
        String username = um.find() ? um.group(1) : "";

        // Method A: TikTok Web Live Room API (gives all qualities: origin, full_hd1, hd1, sd2, sd1 in HLS & FLV)
        if (!username.isEmpty() && (isLive || !finalUrl.contains("/video/"))) {
            try {
                String apiUrl = "https://www.tiktok.com/api-live/user/room/?aid=1988&sourceType=54&uniqueId=" + URLEncoder.encode(username, "UTF-8");
                HttpResp ar = doHttp("GET", apiUrl, h, null);
                if (ar.code == 200 && ar.text != null && ar.text.contains("stream_data")) {
                    JSONObject aj = new JSONObject(ar.text);
                    JSONObject data = aj.optJSONObject("data");
                    if (data != null) {
                        JSONObject lr = data.optJSONObject("liveRoom");
                        if (lr != null) {
                            title = lr.optString("title", "@" + username + " LIVE");
                            isLive = true;
                            parseTikTokStreamDataNode(lr.optJSONObject("streamData"), items, rawUrl);
                            if (items.isEmpty()) {
                                parseTikTokStreamDataNode(lr.optJSONObject("hevcStreamData"), items, rawUrl);
                            }
                        }
                    }
                }
            } catch (Exception ignored) {}
        }

        // Method B: Parse SIGI_STATE / embedded JSON from HTML
        if (items.isEmpty() && !html.isEmpty()) {
            Matcher sm = Pattern.compile("\"stream_data\"\\s*:\\s*\"((?:\\\\.|[^\"])*)\"").matcher(html);
            if (sm.find()) {
                try {
                    String unesc = new JSONObject("{\"s\":\"" + sm.group(1) + "\"}").getString("s");
                    parseTikTokStreamDataJson(unesc, items, rawUrl);
                    isLive = true;
                } catch (Exception ignored) {}
            }
            // VOD video playAddr / downloadAddr fallback
            if (items.isEmpty()) {
                Matcher pm = Pattern.compile("\"(?:playAddr|downloadAddr)\"\\s*:\\s*\"(https?:\\\\?/\\\\?/[^\"]+)\"").matcher(html);
                Set<String> seen = new HashSet<>();
                while (pm.find()) {
                    String u = pm.group(1).replace("\\u002F", "/").replace("\\u0026", "&").replace("\\/", "/");
                    if (seen.add(u)) {
                        JSONObject it = new JSONObject();
                        it.put("label", "TikTok Video (MP4)");
                        it.put("resolution", "Asli");
                        it.put("height", 720);
                        it.put("type", "MP4");
                        it.put("url", u);
                        it.put("audioUrl", "");
                        it.put("referer", "https://www.tiktok.com/");
                        it.put("userAgent", DESKTOP_UA);
                        it.put("isLive", false);
                        it.put("ipLocked", false);
                        it.put("originalUrl", rawUrl);
                        items.add(it);
                    }
                }
            }
        }

        JSONArray arr = new JSONArray();
        for (JSONObject it : items) arr.put(it);
        out.put("ok", arr.length() > 0);
        out.put("title", title);
        out.put("isLive", isLive);
        out.put("streams", arr);
        if (arr.length() == 0) {
            out.put("needsSniffer", true);
            out.put("error", "TikTok sedang offline atau dibatasi captcha. Coba buka lewat Web Sniffer di bawah.");
        }
        return out;
    }

    private void parseTikTokStreamDataNode(JSONObject streamDataNode, List<JSONObject> items, String rawUrl) {
        if (streamDataNode == null) return;
        JSONObject pull = streamDataNode.optJSONObject("pull_data");
        if (pull == null) return;
        String sdStr = pull.optString("stream_data", "");
        if (!sdStr.isEmpty()) {
            parseTikTokStreamDataJson(sdStr, items, rawUrl);
        }
    }

    private void parseTikTokStreamDataJson(String jsonStr, List<JSONObject> items, String rawUrl) {
        try {
            JSONObject root = new JSONObject(jsonStr);
            JSONObject data = root.optJSONObject("data");
            if (data == null) return;
            String[][] order = new String[][]{
                {"origin", "Original (Tertinggi)", "1080"},
                {"uhd", "UHD / 1080p+", "1080"},
                {"full_hd1", "1080p (Full HD)", "1080"},
                {"hd1", "720p (HD)", "720"},
                {"sd2", "540p (SD+)", "540"},
                {"sd1", "480p (SD)", "480"},
                {"ld", "360p (Ringan)", "360"}
            };
            Set<String> seen = new HashSet<>();
            for (String[] q : order) {
                JSONObject qObj = data.optJSONObject(q[0]);
                if (qObj == null) continue;
                JSONObject main = qObj.optJSONObject("main");
                if (main == null) continue;
                String hls = main.optString("hls", "");
                String flv = main.optString("flv", "");
                int h = Integer.parseInt(q[2]);
                if (!hls.isEmpty() && seen.add(hls)) {
                    JSONObject it = new JSONObject();
                    it.put("label", q[1] + " (HLS .m3u8)");
                    it.put("resolution", q[2] + "p");
                    it.put("height", h);
                    it.put("type", "HLS");
                    it.put("url", hls);
                    it.put("audioUrl", "");
                    it.put("referer", "https://www.tiktok.com/");
                    it.put("userAgent", DESKTOP_UA);
                    it.put("isLive", true);
                    it.put("ipLocked", false);
                    it.put("originalUrl", rawUrl);
                    items.add(it);
                }
                if (!flv.isEmpty() && seen.add(flv)) {
                    JSONObject it = new JSONObject();
                    it.put("label", q[1] + " (FLV Live)");
                    it.put("resolution", q[2] + "p");
                    it.put("height", h);
                    it.put("type", "FLV");
                    it.put("url", flv);
                    it.put("audioUrl", "");
                    it.put("referer", "https://www.tiktok.com/");
                    it.put("userAgent", DESKTOP_UA);
                    it.put("isLive", true);
                    it.put("ipLocked", false);
                    it.put("originalUrl", rawUrl);
                    items.add(it);
                }
            }
        } catch (Exception ignored) {}
    }

    // ---------- 3. KICK EXTRACTOR (API v2 -> HLS Variant Parser, with Cloudflare Sniffer handoff) ----------
    private JSONObject extractKick(String rawUrl) throws Exception {
        JSONObject out = new JSONObject();
        out.put("platform", "Kick");
        out.put("originalUrl", rawUrl);
        out.put("ipLocked", false);

        Map<String, String> h = new HashMap<>();
        h.put("User-Agent", DESKTOP_UA);
        h.put("Accept", "application/json, text/plain, */*");
        h.put("Referer", "https://kick.com/");

        // Check Kick VOD (/video/<uuid>)
        Matcher vm = Pattern.compile("kick\\.com/[^/]+/videos/([A-Za-z0-9-]+)|kick\\.com/video/([A-Za-z0-9-]+)").matcher(rawUrl);
        if (vm.find()) {
            String vid = vm.group(1) != null ? vm.group(1) : vm.group(2);
            HttpResp vr = doHttp("GET", "https://kick.com/api/v1/video/" + vid, h, null);
            if (vr.code == 200 && vr.text != null) {
                JSONObject vj = new JSONObject(vr.text);
                String src = vj.optString("source", "");
                if (!src.isEmpty()) {
                    JSONObject res = extractHlsDirect(src, h, "Kick VOD", rawUrl, false);
                    res.put("title", vj.optString("session_title", "Kick VOD"));
                    return res;
                }
            }
            out.put("ok", false);
            out.put("needsSniffer", true);
            out.put("error", "Kick VOD dilindungi Cloudflare (HTTP " + vr.code + "). Tekan Web Sniffer di bawah untuk menyadap .m3u8 otomatis.");
            return out;
        }

        Matcher cm = Pattern.compile("kick\\.com/([A-Za-z0-9_-]+)").matcher(rawUrl);
        if (!cm.find()) {
            out.put("ok", false);
            out.put("needsSniffer", true);
            out.put("error", "Nama channel Kick tidak ditemukan di link.");
            return out;
        }
        String slug = cm.group(1);

        String playbackUrl = "";
        String title = "Kick: " + slug;
        int lastCode = 0;

        String[] endpoints = new String[]{
            "https://kick.com/api/v2/channels/" + slug,
            "https://kick.com/api/v2/channels/" + slug + "/livestream"
        };
        for (String ep : endpoints) {
            HttpResp r = doHttp("GET", ep, h, null);
            lastCode = r.code;
            if (r.code == 200 && r.text != null && r.text.trim().startsWith("{")) {
                JSONObject j = new JSONObject(r.text);
                playbackUrl = j.optString("playback_url", "");
                if (playbackUrl.isEmpty() && j.optJSONObject("data") != null) {
                    playbackUrl = j.optJSONObject("data").optString("playback_url", "");
                }
                JSONObject ls = j.optJSONObject("livestream");
                if (ls != null) {
                    title = ls.optString("session_title", title);
                }
                if (!playbackUrl.isEmpty()) break;
            }
        }

        if (!playbackUrl.isEmpty()) {
            JSONObject res = extractHlsDirect(playbackUrl, h, "Kick", rawUrl, false);
            res.put("title", title);
            res.put("isLive", true);
            return res;
        }

        out.put("ok", false);
        out.put("needsSniffer", true);
        if (lastCode == 403 || lastCode == 503) {
            out.put("error", "Kick dilindungi Cloudflare (HTTP " + lastCode + "). Tekan tombol Web Sniffer di bawah — browser bawaan akan melewati Cloudflare dan menyadap link .m3u8 otomatis.");
        } else {
            out.put("error", "Channel Kick sedang offline atau tidak ditemukan (HTTP " + lastCode + "). Coba cek lewat Web Sniffer.");
        }
        return out;
    }

    // ---------- 4. TWITCH LIVE EXTRACTOR ----------
    private JSONObject extractTwitch(String rawUrl) throws Exception {
        JSONObject out = new JSONObject();
        out.put("platform", "Twitch");
        out.put("originalUrl", rawUrl);
        out.put("ipLocked", false);

        Matcher cm = Pattern.compile("twitch\\.tv/([A-Za-z0-9_]+)").matcher(rawUrl);
        if (!cm.find()) {
            out.put("ok", false);
            out.put("needsSniffer", true);
            out.put("error", "Nama channel Twitch tidak ditemukan.");
            return out;
        }
        String channel = cm.group(1).toLowerCase(Locale.ROOT);

        JSONObject gql = new JSONObject();
        gql.put("operationName", "PlaybackAccessToken_Template");
        gql.put("query", "query PlaybackAccessToken_Template($login: String!, $isLive: Boolean!, $vodID: ID!, $isVod: Boolean!, $playerType: String!) { streamPlaybackAccessToken(channelName: $login, params: {platform: \"web\", playerBackend: \"mediaplayer\", playerType: $playerType}) @include(if: $isLive) { value signature } videoPlaybackAccessToken(id: $vodID, params: {platform: \"web\", playerBackend: \"mediaplayer\", playerType: $playerType}) @include(if: $isVod) { value signature } }");
        JSONObject vars = new JSONObject();
        vars.put("isLive", true);
        vars.put("login", channel);
        vars.put("isVod", false);
        vars.put("vodID", "");
        vars.put("playerType", "site");
        gql.put("variables", vars);

        Map<String, String> h = new HashMap<>();
        h.put("Client-ID", "kimne78kx3ncx6brgo4mv6wki5h1ko");
        h.put("Content-Type", "application/json");
        h.put("User-Agent", DESKTOP_UA);

        HttpResp r = doHttp("POST", "https://gql.twitch.tv/gql", h, gql.toString());
        if (r.code == 200 && r.text != null) {
            JSONObject root = new JSONObject(r.text);
            JSONObject tok = root.optJSONObject("data") != null ? root.optJSONObject("data").optJSONObject("streamPlaybackAccessToken") : null;
            if (tok != null && !tok.optString("signature", "").isEmpty()) {
                String sig = tok.getString("signature");
                String val = tok.getString("value");
                String m3u8 = "https://usher.ttvnw.net/api/channel/hls/" + channel + ".m3u8?allow_source=true&fast_bread=true&p="
                        + (100000 + secureRandom.nextInt(899999))
                        + "&player_backend=mediaplayer&playlist_include_framerate=true&sig="
                        + URLEncoder.encode(sig, "UTF-8") + "&token=" + URLEncoder.encode(val, "UTF-8");
                JSONObject res = extractHlsDirect(m3u8, null, "Twitch", rawUrl, false);
                res.put("title", "Twitch: " + channel);
                return res;
            }
        }
        out.put("ok", false);
        out.put("needsSniffer", true);
        out.put("error", "Channel Twitch sedang offline atau gagal mengambil token. Coba lewat Web Sniffer.");
        return out;
    }

    // ---------- 5. DIRECT HLS (.m3u8) PARSER ----------
    private JSONObject extractHlsDirect(String m3u8Url, Map<String, String> extraHeaders, String platform, String originalUrl, boolean ipLocked) throws Exception {
        JSONObject out = new JSONObject();
        out.put("platform", platform);
        out.put("originalUrl", originalUrl);
        out.put("ipLocked", ipLocked);

        Map<String, String> h = new HashMap<>();
        h.put("User-Agent", DESKTOP_UA);
        if (extraHeaders != null) h.putAll(extraHeaders);

        HttpResp r = doHttp("GET", m3u8Url, h, null);
        if (r.code < 200 || r.code >= 300 || r.text == null || !r.text.contains("#EXTM3U")) {
            out.put("ok", false);
            out.put("error", "Gagal memuat playlist HLS (HTTP " + r.code + ").");
            return out;
        }

        String text = r.text;
        String baseUrl = r.finalUrl != null ? r.finalUrl : m3u8Url;
        String[] lines = text.split("\\r?\\n");

        // Parse separate audio tracks (#EXT-X-MEDIA:TYPE=AUDIO)
        Map<String, String> audioGroups = new HashMap<>();
        for (String line : lines) {
            if (line.startsWith("#EXT-X-MEDIA:") && line.contains("TYPE=AUDIO")) {
                String gid = extractAttr(line, "GROUP-ID");
                String auri = extractAttr(line, "URI");
                if (gid != null && auri != null && !auri.isEmpty()) {
                    String fullA = new URL(new URL(baseUrl), auri).toString();
                    if (!audioGroups.containsKey(gid) || line.contains("DEFAULT=YES")) {
                        audioGroups.put(gid, fullA);
                    }
                }
            }
        }

        List<JSONObject> variants = new ArrayList<>();
        for (int i = 0; i < lines.length; i++) {
            String line = lines[i].trim();
            if (line.startsWith("#EXT-X-STREAM-INF:")) {
                String next = "";
                for (int j = i + 1; j < lines.length; j++) {
                    String cand = lines[j].trim();
                    if (!cand.isEmpty() && !cand.startsWith("#")) {
                        next = cand;
                        break;
                    }
                }
                if (next.isEmpty()) continue;
                String fullUrl = new URL(new URL(baseUrl), next).toString();
                String resStr = extractAttrRaw(line, "RESOLUTION");
                String bwStr = extractAttrRaw(line, "BANDWIDTH");
                String fpsStr = extractAttrRaw(line, "FRAME-RATE");
                String audGrp = extractAttr(line, "AUDIO");

                int w = 0, ht = 0, bwKbps = 0, fps = 0;
                if (resStr != null && resStr.contains("x")) {
                    String[] p = resStr.split("x");
                    try { w = Integer.parseInt(p[0].trim()); ht = Integer.parseInt(p[1].trim()); } catch (Exception ignored) {}
                }
                if (bwStr != null) {
                    try { bwKbps = Integer.parseInt(bwStr.trim()) / 1000; } catch (Exception ignored) {}
                }
                if (fpsStr != null) {
                    try { fps = Math.round(Float.parseFloat(fpsStr.trim())); } catch (Exception ignored) {}
                }
                String lbl = ht > 0 ? (ht + "p" + (fps >= 48 ? fps : "")) : (bwKbps > 0 ? (bwKbps + " kbps") : "HLS Varian");
                if (bwKbps > 0) lbl += " (" + bwKbps + "k)";
                String pairedAudio = (audGrp != null && audioGroups.containsKey(audGrp)) ? audioGroups.get(audGrp) : "";

                JSONObject it = new JSONObject();
                it.put("label", lbl);
                it.put("resolution", (w > 0 && ht > 0) ? (w + "x" + ht) : lbl);
                it.put("height", ht);
                it.put("fps", fps);
                it.put("bitrateKbps", bwKbps);
                it.put("type", "HLS .m3u8");
                it.put("url", fullUrl);
                it.put("audioUrl", pairedAudio);
                it.put("isLive", true);
                it.put("ipLocked", ipLocked);
                it.put("originalUrl", originalUrl);
                variants.add(it);
            }
        }

        boolean isLive = !text.contains("#EXT-X-ENDLIST");
        if (!variants.isEmpty()) {
            // Peek first variant to verify Live vs VOD accurately
            try {
                HttpResp vr = doHttp("GET", variants.get(0).getString("url"), h, null);
                if (vr.code == 200 && vr.text != null) {
                    isLive = !vr.text.contains("#EXT-X-ENDLIST");
                }
            } catch (Exception ignored) {}
            for (JSONObject v : variants) v.put("isLive", isLive);
            Collections.sort(variants, (a, b) -> {
                int dh = Integer.compare(b.optInt("height", 0), a.optInt("height", 0));
                if (dh != 0) return dh;
                return Integer.compare(b.optInt("bitrateKbps", 0), a.optInt("bitrateKbps", 0));
            });
            // Also include Master Playlist option at the bottom
            JSONObject master = new JSONObject();
            master.put("label", "Master Playlist (Otomatis)");
            master.put("resolution", "Adaptif");
            master.put("height", 0);
            master.put("fps", 0);
            master.put("bitrateKbps", 0);
            master.put("type", "HLS Master");
            master.put("url", baseUrl);
            master.put("audioUrl", "");
            master.put("isLive", isLive);
            master.put("ipLocked", ipLocked);
            master.put("originalUrl", originalUrl);
            variants.add(master);
        } else {
            // Single media playlist (no master variants)
            JSONObject single = new JSONObject();
            single.put("label", isLive ? "HLS Live Stream" : "HLS Video (VOD)");
            single.put("resolution", "Asli");
            single.put("height", 0);
            single.put("type", "HLS .m3u8");
            single.put("url", baseUrl);
            single.put("audioUrl", "");
            single.put("isLive", isLive);
            single.put("ipLocked", ipLocked);
            single.put("originalUrl", originalUrl);
            variants.add(single);
        }

        JSONArray arr = new JSONArray();
        for (JSONObject v : variants) arr.put(v);
        out.put("ok", true);
        out.put("title", platform + (isLive ? " (LIVE)" : " (VOD)"));
        out.put("isLive", isLive);
        out.put("streams", arr);
        return out;
    }

    // ---------- 6. DIRECT DASH (.mpd) PARSER ----------
    private JSONObject extractDashDirect(String mpdUrl, Map<String, String> extraHeaders) throws Exception {
        JSONObject out = new JSONObject();
        out.put("platform", "MPEG-DASH");
        out.put("originalUrl", mpdUrl);
        out.put("ipLocked", false);

        Map<String, String> h = new HashMap<>();
        h.put("User-Agent", DESKTOP_UA);
        if (extraHeaders != null) h.putAll(extraHeaders);
        HttpResp r = doHttp("GET", mpdUrl, h, null);
        if (r.code < 200 || r.code >= 300 || r.text == null) {
            out.put("ok", false);
            out.put("error", "Gagal memuat manifest DASH (HTTP " + r.code + ").");
            return out;
        }
        String xml = r.text;
        boolean isLive = xml.toLowerCase(Locale.ROOT).contains("type=\"dynamic\"");
        JSONArray arr = new JSONArray();

        JSONObject mainItem = new JSONObject();
        mainItem.put("label", "MPEG-DASH Manifest (" + (isLive ? "LIVE" : "VOD") + ")");
        mainItem.put("resolution", "Semua Kualitas (FFmpeg auto)");
        mainItem.put("height", 0);
        mainItem.put("type", "DASH .mpd");
        mainItem.put("url", r.finalUrl != null ? r.finalUrl : mpdUrl);
        mainItem.put("audioUrl", "");
        mainItem.put("isLive", isLive);
        mainItem.put("ipLocked", false);
        mainItem.put("originalUrl", mpdUrl);
        arr.put(mainItem);

        // List detected heights inside MPD for info
        Matcher rm = Pattern.compile("<Representation[^>]+height=\"(\\d+)\"[^>]*>").matcher(xml);
        Set<Integer> heights = new HashSet<>();
        while (rm.find()) {
            try { heights.add(Integer.parseInt(rm.group(1))); } catch (Exception ignored) {}
        }
        List<Integer> hList = new ArrayList<>(heights);
        Collections.sort(hList, Collections.reverseOrder());
        for (int ht : hList) {
            JSONObject it = new JSONObject();
            it.put("label", ht + "p (DASH — pilih di Kualitas Output)");
            it.put("resolution", ht + "p");
            it.put("height", ht);
            it.put("type", "DASH .mpd");
            it.put("url", r.finalUrl != null ? r.finalUrl : mpdUrl);
            it.put("audioUrl", "");
            it.put("isLive", isLive);
            it.put("ipLocked", false);
            it.put("originalUrl", mpdUrl);
            arr.put(it);
        }

        out.put("ok", true);
        out.put("title", "MPEG-DASH " + (isLive ? "LIVE" : "VOD"));
        out.put("isLive", isLive);
        out.put("streams", arr);
        return out;
    }

    // ---------- 7. GENERIC WEBPAGE EXTRACTOR ----------
    private JSONObject extractGenericPage(String rawUrl) throws Exception {
        JSONObject out = new JSONObject();
        out.put("platform", "Web");
        out.put("originalUrl", rawUrl);
        out.put("ipLocked", false);

        Map<String, String> h = new HashMap<>();
        h.put("User-Agent", DESKTOP_UA);
        HttpResp r = doHttp("GET", rawUrl, h, null);
        String body = r.text != null ? r.text : "";

        if (body.trim().startsWith("#EXTM3U")) {
            return extractHlsDirect(rawUrl, h, "HLS", rawUrl, false);
        }
        if (body.contains("<MPD")) {
            return extractDashDirect(rawUrl, h);
        }

        Matcher m = Pattern.compile("(https?:\\\\?/\\\\?/[^\"'\\s<>\\\\]+?\\.(?:m3u8|mpd|mp4|flv)(?:\\?[^\"'\\s<>\\\\]*)?)", Pattern.CASE_INSENSITIVE).matcher(body);
        Set<String> found = new HashSet<>();
        JSONArray arr = new JSONArray();
        while (m.find() && arr.length() < 12) {
            String u = m.group(1).replace("\\/", "/");
            if (!found.add(u)) continue;
            if (u.toLowerCase(Locale.ROOT).contains(".m3u8")) {
                JSONObject hls = extractHlsDirect(u, h, "Web HLS", rawUrl, false);
                if (hls.optBoolean("ok", false)) return hls;
            }
            JSONObject it = new JSONObject();
            it.put("label", "Media Web Terdeteksi");
            it.put("resolution", "Asli");
            it.put("height", 0);
            it.put("type", u.contains(".mpd") ? "DASH" : (u.contains(".flv") ? "FLV" : "MP4"));
            it.put("url", u);
            it.put("audioUrl", "");
            it.put("referer", rawUrl);
            it.put("isLive", u.contains(".m3u8") || u.contains(".flv"));
            it.put("ipLocked", false);
            it.put("originalUrl", rawUrl);
            arr.put(it);
        }

        if (arr.length() > 0) {
            out.put("ok", true);
            out.put("title", "Link Media Situs");
            out.put("isLive", false);
            out.put("streams", arr);
            return out;
        }

        out.put("ok", false);
        out.put("needsSniffer", true);
        out.put("error", "Situs ini memuat video lewat JavaScript/Player. Tekan tombol Web Sniffer di bawah, putar videonya, lalu tekan Scan/Selesai.");
        return out;
    }

    private String extractAttr(String line, String name) {
        Matcher m = Pattern.compile(name + "=\"([^\"]+)\"").matcher(line);
        return m.find() ? m.group(1) : null;
    }

    private String extractAttrRaw(String line, String name) {
        Matcher m = Pattern.compile(name + "=([^,\\s]+)").matcher(line);
        return m.find() ? m.group(1).replace("\"", "") : null;
    }

    private String extractJsonObjectAfter(String text, String marker) {
        int idx = text.indexOf(marker);
        if (idx < 0) return null;
        int brace = text.indexOf('{', idx);
        if (brace < 0) return null;
        int depth = 0;
        boolean inStr = false;
        boolean esc = false;
        for (int i = brace; i < text.length(); i++) {
            char c = text.charAt(i);
            if (inStr) {
                if (esc) { esc = false; }
                else if (c == '\\') { esc = true; }
                else if (c == '"') { inStr = false; }
            } else {
                if (c == '"') { inStr = true; }
                else if (c == '{') { depth++; }
                else if (c == '}') {
                    depth--;
                    if (depth == 0) return text.substring(brace, i + 1);
                }
            }
        }
        return null;
    }


    @JavascriptInterface
    public String sealGitHubSecret(String secretValue, String base64PublicKey) {
        try {
            return SealedBox.sealForGitHub(secretValue, base64PublicKey, secureRandom);
        } catch (Exception e) {
            return "ERR:" + e.getMessage();
        }
    }

    @JavascriptInterface
    public String readAssetBase64(String assetPath) {
        try (InputStream is = activity.getAssets().open(assetPath)) {
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int n;
            while ((n = is.read(buf)) != -1) {
                baos.write(buf, 0, n);
            }
            return Base64.encodeToString(baos.toByteArray(), Base64.NO_WRAP);
        } catch (Exception e) {
            return "ERR:" + e.getMessage();
        }
    }

    @JavascriptInterface
    public String randomSecretHex(int numBytes) {
        int len = Math.max(12, Math.min(32, numBytes));
        byte[] b = new byte[len];
        secureRandom.nextBytes(b);
        StringBuilder sb = new StringBuilder(len * 2);
        for (byte x : b) {
            sb.append(String.format(Locale.US, "%02x", x & 0xFF));
        }
        return sb.toString();
    }

    @JavascriptInterface
    public void openExternalUrl(final String url) {
        activity.runOnUiThread(() -> {
            try {
                Intent intent = new Intent(Intent.ACTION_VIEW, Uri.parse(url));
                activity.startActivity(intent);
            } catch (Exception ignored) {}
        });
    }

    @JavascriptInterface
    public void openSniffer(final String url) {
        activity.runOnUiThread(() -> activity.openSnifferOverlay(url));
    }

    @JavascriptInterface
    public void clearSniffer() {
        activity.clearSniffedItems();
    }

    @JavascriptInterface
    public String getSniffedLinks() {
        return activity.getSniffedItemsJson();
    }

    private String normalizeCloudUrl(String u) {
        if (u == null) return "";
        String s = u.trim();
        if (s.contains("github.com/") && s.contains("/blob/")) {
            return s.replace("https://github.com/", "https://raw.githubusercontent.com/").replace("/blob/", "/");
        }
        if (s.contains("dropbox.com") && s.contains("dl=0")) {
            return s.replace("dl=0", "dl=1");
        }
        return s;
    }
}
