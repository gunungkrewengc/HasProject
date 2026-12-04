package com.hasproject.app;

import android.content.Context;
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
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.HashMap;
import java.util.Iterator;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

public class HasNativeBridge {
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
                conn.setRequestMethod(method);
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
                    while ((n = is.read(buf)) != -1 && total < 524288) {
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
                headers.put("User-Agent", "Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 Chrome/120.0 Mobile Safari/537.36");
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
