package com.hasproject.app;

import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.media.MediaMetadataRetriever;
import android.net.Uri;
import android.os.Build;
import android.util.Base64;
import android.webkit.JavascriptInterface;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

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
    public boolean isNative() { return true; }

    @JavascriptInterface
    public void savePref(String key, String value) { prefs.edit().putString(key, value).apply(); }

    @JavascriptInterface
    public String loadPref(String key) { return prefs.getString(key, ""); }

    @JavascriptInterface
    public void setFullscreenLandscape(boolean enabled) {
        activity.setCanvasFullscreen(enabled);
    }

    @JavascriptInterface
    public void pickLocalMediaAsync(final String cbId, final String kind) {
        activity.launchMediaPicker(cbId, kind);
    }

    // =========================================================================
    // LOCAL BINARY ASSET STORE (filesDir/hasstudio_assets — zero localStorage bloat!)
    // =========================================================================
    @JavascriptInterface
    public long saveAssetBase64(String assetId, String dataUrlOrB64) {
        try {
            String safeId = assetId.replaceAll("[^A-Za-z0-9._-]", "_");
            String b64 = dataUrlOrB64 != null ? dataUrlOrB64.trim() : "";
            int comma = b64.indexOf(',');
            if (b64.startsWith("data:") && comma > 0) b64 = b64.substring(comma + 1);
            byte[] raw = Base64.decode(b64, Base64.DEFAULT);
            File f = new File(activity.getAssetsStoreDir(), safeId + ".bin");
            try (FileOutputStream fos = new FileOutputStream(f)) { fos.write(raw); }
            return raw.length;
        } catch (Exception e) {
            return -1L;
        }
    }

    @JavascriptInterface
    public String loadAssetBase64(String assetId) {
        try {
            String safeId = assetId.replaceAll("[^A-Za-z0-9._-]", "_");
            File f = new File(activity.getAssetsStoreDir(), safeId + ".bin");
            if (!f.exists() || f.length() == 0) return "";
            byte[] raw = readFileBytes(f);
            return Base64.encodeToString(raw, Base64.NO_WRAP);
        } catch (Exception e) {
            return "";
        }
    }

    @JavascriptInterface
    public long getAssetSizeBytes(String assetId) {
        try {
            String safeId = assetId.replaceAll("[^A-Za-z0-9._-]", "_");
            File f = new File(activity.getAssetsStoreDir(), safeId + ".bin");
            return f.exists() ? f.length() : 0L;
        } catch (Exception e) {
            return 0L;
        }
    }

    @JavascriptInterface
    public boolean deleteAsset(String assetId) {
        try {
            String safeId = assetId.replaceAll("[^A-Za-z0-9._-]", "_");
            File f = new File(activity.getAssetsStoreDir(), safeId + ".bin");
            return !f.exists() || f.delete();
        } catch (Exception e) {
            return false;
        }
    }

    @JavascriptInterface
    public void clearAllAssets() {
        try {
            File[] files = activity.getAssetsStoreDir().listFiles();
            if (files != null) {
                for (File f : files) f.delete();
            }
        } catch (Exception ignored) {}
    }

    private byte[] readFileBytes(File f) throws Exception {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (FileInputStream fis = new FileInputStream(f)) {
            byte[] buf = new byte[8192];
            int n;
            while ((n = fis.read(buf)) != -1) baos.write(buf, 0, n);
        }
        return baos.toByteArray();
    }

    // =========================================================================
    // SAVE LOG TO DOWNLOAD & GITHUB ACTIONS LOGS ZIP EXTRACTOR
    // =========================================================================
    @JavascriptInterface
    public void saveTextToDownloadsAsync(final String cbId, final String filename, final String content) {
        executor.execute(() -> {
            JSONObject r = activity.saveTextToDownloadsSync(filename, content);
            if (!r.optBoolean("ok", false) && r.optBoolean("needsPicker", false)) {
                activity.launchSaveDocumentFallback(cbId, r.optString("filename", "hasstudio-log.txt"), content);
            } else {
                activity.deliverJsCallback(cbId, r.toString());
            }
        });
    }

    @JavascriptInterface
    public void fetchActionJobLogAsync(final String cbId, final String runId, final String user, final String repo, final String pat, final boolean saveToDownload, final String runNum) {
        executor.execute(() -> {
            JSONObject res = new JSONObject();
            HttpURLConnection c1 = null, c2 = null, c3 = null;
            try {
                c1 = (HttpURLConnection) new URL("https://api.github.com/repos/" + user + "/" + repo + "/actions/runs/" + runId + "/jobs").openConnection();
                c1.setRequestMethod("GET");
                c1.setConnectTimeout(15000); c1.setReadTimeout(20000);
                c1.setRequestProperty("Accept", "application/vnd.github+json");
                c1.setRequestProperty("Authorization", "Bearer " + pat);
                c1.setRequestProperty("User-Agent", "HasStudio-App/5.1.3");
                int code1 = c1.getResponseCode();
                if (code1 < 200 || code1 >= 300) throw new Exception("Gagal baca daftar job (HTTP " + code1 + ")");
                String jTxt = readStreamUtf8(c1.getInputStream(), 512 * 1024);
                JSONArray jobs = new JSONObject(jTxt).optJSONArray("jobs");
                if (jobs == null || jobs.length() == 0) throw new Exception("Belum ada job tercatat pada Action ini.");
                JSONObject job = jobs.getJSONObject(jobs.length() - 1);
                long jobId = job.getLong("id");
                String jobName = job.optString("name", "job");

                c2 = (HttpURLConnection) new URL("https://api.github.com/repos/" + user + "/" + repo + "/actions/jobs/" + jobId + "/logs").openConnection();
                c2.setRequestMethod("GET");
                c2.setInstanceFollowRedirects(false);
                c2.setConnectTimeout(15000); c2.setReadTimeout(20000);
                c2.setRequestProperty("Accept", "application/vnd.github+json");
                c2.setRequestProperty("Authorization", "Bearer " + pat);
                c2.setRequestProperty("User-Agent", "HasStudio-App/5.1.3");
                int code2 = c2.getResponseCode();
                String rawLog;
                if (code2 == 301 || code2 == 302 || code2 == 303 || code2 == 307 || code2 == 308) {
                    String loc = c2.getHeaderField("Location");
                    if (loc == null || loc.isEmpty()) throw new Exception("URL log kosong");
                    c3 = (HttpURLConnection) new URL(loc).openConnection();
                    c3.setRequestMethod("GET");
                    c3.setConnectTimeout(15000); c3.setReadTimeout(30000);
                    int code3 = c3.getResponseCode();
                    if (code3 < 200 || code3 >= 300) throw new Exception("Gagal unduh raw log (HTTP " + code3 + ")");
                    rawLog = readStreamUtf8(c3.getInputStream(), 2 * 1024 * 1024);
                } else if (code2 >= 200 && code2 < 300) {
                    rawLog = readStreamUtf8(c2.getInputStream(), 2 * 1024 * 1024);
                } else {
                    throw new Exception("Raw log belum tersedia (HTTP " + code2 + " — log raw GitHub penuh muncul saat job selesai atau gunakan Live Monitor saat berjalan).");
                }

                String safeRun = (runNum != null && !runNum.isEmpty()) ? runNum : runId;
                String fname = "job_log_" + safeRun + ".txt";
                if (saveToDownload) {
                    JSONObject saveRes = activity.saveTextToDownloadsSync(fname, rawLog);
                    if (!saveRes.optBoolean("ok", false) && saveRes.optBoolean("needsPicker", false)) {
                        activity.launchSaveDocumentFallback(cbId, saveRes.optString("filename", fname), rawLog);
                        return;
                    }
                    res.put("savedPath", saveRes.optString("path", ""));
                    if (!saveRes.optBoolean("ok", false)) throw new Exception(saveRes.optString("error", "Gagal menyimpan file"));
                }
                String preview = rawLog.length() > 65000 ? ("...[dipotong bagian awal, klik Simpan job_log.txt untuk file penuh]...\n" + rawLog.substring(rawLog.length() - 65000)) : rawLog;
                res.put("ok", true);
                res.put("jobName", jobName);
                res.put("filename", fname);
                res.put("sizeKB", Math.max(1, rawLog.length() / 1024));
                res.put("logText", preview);
            } catch (Exception e) {
                try { res.put("ok", false); res.put("error", e.getMessage()); } catch (Exception ignored) {}
            } finally {
                if (c1 != null) c1.disconnect();
                if (c2 != null) c2.disconnect();
                if (c3 != null) c3.disconnect();
            }
            activity.deliverJsCallback(cbId, res.toString());
        });
    }

    private String readStreamUtf8(InputStream is, int maxBytes) throws Exception {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n, tot = 0;
        while ((n = is.read(buf)) != -1 && tot < maxBytes) {
            int take = Math.min(n, maxBytes - tot);
            baos.write(buf, 0, take);
            tot += take;
        }
        is.close();
        return baos.toString("UTF-8");
    }

    @JavascriptInterface
    public void downloadActionLogsZipToTxtAsync(final String cbId, final String zipUrl, final String pat, final String filename) {
        executor.execute(() -> {
            JSONObject res = new JSONObject();
            HttpURLConnection conn1 = null;
            HttpURLConnection conn2 = null;
            try {
                // Hop 1: Request GitHub API WITHOUT auto-redirect so Authorization header is NEVER leaked to Azure Blob!
                URL u1 = new URL(zipUrl);
                conn1 = (HttpURLConnection) u1.openConnection();
                conn1.setRequestMethod("GET");
                conn1.setInstanceFollowRedirects(false);
                conn1.setConnectTimeout(15000);
                conn1.setReadTimeout(20000);
                conn1.setRequestProperty("Accept", "application/vnd.github+json");
                conn1.setRequestProperty("Authorization", "Bearer " + pat);
                conn1.setRequestProperty("User-Agent", "HasStudio-App/5.1");
                int code1 = conn1.getResponseCode();
                InputStream zipStream;
                if (code1 == 301 || code1 == 302 || code1 == 303 || code1 == 307 || code1 == 308) {
                    String loc = conn1.getHeaderField("Location");
                    conn1.disconnect();
                    conn1 = null;
                    if (loc == null || loc.isEmpty()) throw new Exception("Redirect Location kosong");
                    // Hop 2: Download ZIP from Azure Blob WITHOUT Authorization header
                    conn2 = (HttpURLConnection) new URL(loc).openConnection();
                    conn2.setRequestMethod("GET");
                    conn2.setConnectTimeout(15000);
                    conn2.setReadTimeout(30000);
                    int code2 = conn2.getResponseCode();
                    if (code2 < 200 || code2 >= 300) throw new Exception("Gagal unduh ZIP log (HTTP " + code2 + ")");
                    zipStream = conn2.getInputStream();
                } else if (code1 >= 200 && code1 < 300) {
                    zipStream = conn1.getInputStream();
                } else {
                    throw new Exception("Log GitHub belum tersedia / kadaluarsa (HTTP " + code1 + ")");
                }

                StringBuilder sb = new StringBuilder();
                try (ZipInputStream zis = new ZipInputStream(zipStream)) {
                    ZipEntry entry;
                    byte[] buf = new byte[8192];
                    int totalWritten = 0;
                    while ((entry = zis.getNextEntry()) != null && totalWritten < 3 * 1024 * 1024) {
                        if (!entry.isDirectory() && entry.getName().toLowerCase(Locale.ROOT).endsWith(".txt")) {
                            sb.append("========== ").append(entry.getName()).append(" ==========\n");
                            int n;
                            while ((n = zis.read(buf)) != -1 && totalWritten < 3 * 1024 * 1024) {
                                sb.append(new String(buf, 0, n, StandardCharsets.UTF_8));
                                totalWritten += n;
                            }
                            sb.append("\n\n");
                        }
                        zis.closeEntry();
                    }
                }
                String fullLog = sb.toString();
                if (fullLog.trim().isEmpty()) throw new Exception("Arsip log kosong.");
                JSONObject saveRes = activity.saveTextToDownloadsSync(filename, fullLog);
                if (!saveRes.optBoolean("ok", false) && saveRes.optBoolean("needsPicker", false)) {
                    activity.launchSaveDocumentFallback(cbId, saveRes.optString("filename", "hasstudio-action-log.txt"), fullLog);
                    return;
                }
                saveRes.put("sizeKB", Math.max(1, fullLog.length() / 1024));
                activity.deliverJsCallback(cbId, saveRes.toString());
                return;
            } catch (Exception e) {
                try {
                    res.put("ok", false);
                    res.put("error", e.getMessage());
                } catch (Exception ignored) {}
            } finally {
                if (conn1 != null) conn1.disconnect();
                if (conn2 != null) conn2.disconnect();
            }
            activity.deliverJsCallback(cbId, res.toString());
        });
    }

    // =========================================================================
    // AES-256-GCM ENCRYPTION / DECRYPTION
    // =========================================================================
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
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(keyBytes, "AES"), new GCMParameterSpec(128, iv));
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
            if (raw.length < 45 || raw[0] != 0x01) return "ERR:Invalid payload";
            byte[] salt = new byte[16];
            byte[] iv = new byte[12];
            byte[] ct = new byte[raw.length - 29];
            System.arraycopy(raw, 1, salt, 0, 16);
            System.arraycopy(raw, 17, iv, 0, 12);
            System.arraycopy(raw, 29, ct, 0, ct.length);
            PBEKeySpec spec = new PBEKeySpec(secret.toCharArray(), salt, 100000, 256);
            SecretKeyFactory skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            byte[] keyBytes = skf.generateSecret(spec).getEncoded();
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(keyBytes, "AES"), new GCMParameterSpec(128, iv));
            return new String(cipher.doFinal(ct), StandardCharsets.UTF_8);
        } catch (Exception e) {
            return "ERR:" + e.getMessage();
        }
    }

    // =========================================================================
    // ZERO-CORS HTTP CLIENT (ETag 304 + X-RateLimit-Remaining + Retry-After + DELETE)
    // =========================================================================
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
                conn.setReadTimeout(25000);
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
                    try (OutputStream os = conn.getOutputStream()) { os.write(bytes); }
                }

                int code = conn.getResponseCode();
                String etag = conn.getHeaderField("ETag");
                String rateRem = conn.getHeaderField("X-RateLimit-Remaining");
                String rateReset = conn.getHeaderField("X-RateLimit-Reset");
                String retryAfter = conn.getHeaderField("Retry-After");

                ByteArrayOutputStream baos = new ByteArrayOutputStream();
                if (code != 304 && code != 204) {
                    InputStream is = (code >= 200 && code < 400) ? conn.getInputStream() : conn.getErrorStream();
                    if (is != null) {
                        byte[] buf = new byte[8192];
                        int n, total = 0;
                        while ((n = is.read(buf)) != -1 && total < 2 * 1024 * 1024) {
                            baos.write(buf, 0, n);
                            total += n;
                        }
                        is.close();
                    }
                }
                res.put("ok", (code >= 200 && code < 300) || code == 304);
                res.put("notModified", code == 304);
                res.put("status", code);
                res.put("text", code == 304 ? "" : baos.toString("UTF-8"));
                if (etag != null) res.put("etag", etag);
                if (rateRem != null) res.put("rateRemaining", rateRem);
                if (rateReset != null) res.put("rateReset", rateReset);
                if (retryAfter != null) res.put("retryAfter", retryAfter);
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

    // =========================================================================
    // 4-LAYER UNIVERSAL PROBE & 1-FRAME EXTRACTOR (Image/GIF, HLS Local Seg, Web, Direct)
    // =========================================================================
    @JavascriptInterface
    public void probeMediaAsync(final String cbId, final String rawUrl, final String headersJson) {
        executor.execute(() -> {
            JSONObject res = new JSONObject();
            File tempSeg = null;
            try {
                String url = normalizeCloudUrl(rawUrl);
                Map<String, String> headers = buildProbeHeaders(url, headersJson);

                // Layer 1: Peek Content-Type & magic bytes (handles images, GIFs, extensionless HLS, HTML pages)
                byte[] peek = new byte[0];
                String ctype = "";
                String finalUrl = url;
                try {
                    HttpURLConnection c = openFollowingRedirects(url, headers, 12000);
                    if (c != null) {
                        finalUrl = c.getURL().toString();
                        ctype = c.getContentType() != null ? c.getContentType().toLowerCase(Locale.ROOT) : "";
                        int code = c.getResponseCode();
                        if (code >= 200 && code < 300) {
                            try (InputStream is = c.getInputStream()) {
                                ByteArrayOutputStream baos = new ByteArrayOutputStream();
                                byte[] b = new byte[4096];
                                int n, tot = 0;
                                while ((n = is.read(b)) != -1 && tot < 65536) {
                                    baos.write(b, 0, n);
                                    tot += n;
                                    if (ctype.startsWith("video/") || ctype.startsWith("audio/") || ctype.contains("octet-stream")) break;
                                }
                                peek = baos.toByteArray();
                            }
                        }
                        c.disconnect();
                    }
                } catch (Exception ignored) {}

                String peekHead = new String(peek, 0, Math.min(peek.length, 512), StandardCharsets.ISO_8859_1).trim();

                // Layer 1A: Direct Image / GIF / WebP
                boolean isImgMagic = ctype.startsWith("image/")
                        || (peek.length >= 4 && ((peek[0] & 0xFF) == 0x89 && peek[1] == 'P'))
                        || (peek.length >= 3 && (peek[0] & 0xFF) == 0xFF && (peek[1] & 0xFF) == 0xD8)
                        || peekHead.startsWith("GIF87a") || peekHead.startsWith("GIF89a")
                        || (peekHead.startsWith("RIFF") && peekHead.contains("WEBP"));
                if (isImgMagic) {
                    byte[] imgRaw = downloadBytesLimited(finalUrl, headers, 6 * 1024 * 1024);
                    if (imgRaw != null && imgRaw.length > 0) {
                        Bitmap bmp = BitmapFactory.decodeByteArray(imgRaw, 0, imgRaw.length);
                        if (bmp != null) {
                            int w = bmp.getWidth(), h = bmp.getHeight();
                            String frame = bitmapToPreviewDataUrl(bmp);
                            bmp.recycle();
                            res.put("ok", true);
                            res.put("width", w);
                            res.put("height", h);
                            res.put("isImage", true);
                            res.put("isAnimated", peekHead.startsWith("GIF"));
                            res.put("isLiveHint", false);
                            res.put("frame", frame);
                            activity.deliverJsCallback(cbId, res.toString());
                            return;
                        }
                    }
                }

                // Layer 3 early routing: If HTML page, auto-extract stream URL first!
                boolean isHtml = ctype.contains("text/html") || peekHead.toLowerCase(Locale.ROOT).startsWith("<!doctype") || peekHead.toLowerCase(Locale.ROOT).startsWith("<html");
                String mediaTarget = finalUrl;
                boolean isHlsManifest = peekHead.startsWith("#EXTM3U") || ctype.contains("mpegurl") || mediaTarget.toLowerCase(Locale.ROOT).contains(".m3u8");
                boolean isLiveHint = false;

                String lowUrl = url.toLowerCase(Locale.ROOT);
                boolean isYtUrl = lowUrl.contains("youtube.com") || lowUrl.contains("youtu.be");
                if (isYtUrl) {
                    String ytId = extractYouTubeId(url);
                    if (ytId != null) {
                        JSONObject ytRes = probeYouTubePreview(url, ytId, headers);
                        if (ytRes != null && ytRes.optBoolean("ok", false)) {
                            activity.deliverJsCallback(cbId, ytRes.toString());
                            return;
                        }
                    }
                }

                if (isHtml) {
                    JSONObject ext = extractStreamInternal(url);
                    if (ext.optBoolean("ok", false)) {
                        JSONArray arr = ext.optJSONArray("streams");
                        if (arr != null && arr.length() > 0) {
                            JSONObject chosen = arr.getJSONObject(0);
                            for (int i = 0; i < arr.length(); i++) {
                                JSONObject cand = arr.getJSONObject(i);
                                if ("MP4".equalsIgnoreCase(cand.optString("type", "")) && cand.optInt("height", 0) > 0 && cand.optInt("height", 0) <= 720) {
                                    chosen = cand;
                                    break;
                                }
                            }
                            mediaTarget = chosen.optString("url", mediaTarget);
                            isLiveHint = ext.optBoolean("isLive", false) || chosen.optBoolean("isLive", false);
                            if (!chosen.optString("referer", "").isEmpty()) headers.put("Referer", chosen.optString("referer"));
                            if (!chosen.optString("userAgent", "").isEmpty()) headers.put("User-Agent", chosen.optString("userAgent"));
                            isHlsManifest = mediaTarget.toLowerCase(Locale.ROOT).contains(".m3u8") || chosen.optString("type", "").toLowerCase(Locale.ROOT).contains("hls");
                        }
                    }
                }

                // Layer 2: Live HLS / Extensionless Proxy -> Download 1 local segment (+ init fMP4) to beat 0x80000000!
                if (isHlsManifest) {
                    HlsSegmentFetch seg = fetchOneHlsSegmentLocal(mediaTarget, headers);
                    if (seg != null && seg.file != null && seg.file.exists()) {
                        tempSeg = seg.file;
                        isLiveHint = isLiveHint || seg.isLive;
                        JSONObject localRes = runMmrLocal(tempSeg.getAbsolutePath(), isLiveHint);
                        if (localRes.optBoolean("ok", false)) {
                            activity.deliverJsCallback(cbId, localRes.toString());
                            return;
                        }
                    }
                }

                // Layer 4: Direct MediaMetadataRetriever with complete headers
                boolean isDashManifest = peekHead.contains("<MPD") || ctype.contains("dash+xml") || mediaTarget.toLowerCase(Locale.ROOT).contains(".mpd");
                if (isDashManifest) {
                    DashSegmentFetch dseg = fetchOneDashSegmentLocal(mediaTarget, headers);
                    if (dseg != null) {
                        if (dseg.file != null && dseg.file.exists()) {
                            tempSeg = dseg.file;
                            JSONObject localRes = runMmrLocal(tempSeg.getAbsolutePath(), dseg.isLive);
                            if (localRes.optBoolean("ok", false)) {
                                if (dseg.maxW > 0 && dseg.maxH > 0) {
                                    localRes.put("width", dseg.maxW);
                                    localRes.put("height", dseg.maxH);
                                }
                                activity.deliverJsCallback(cbId, localRes.toString());
                                return;
                            }
                        }
                        if (dseg.maxW > 0 && dseg.maxH > 0) {
                            res.put("ok", true);
                            res.put("width", dseg.maxW);
                            res.put("height", dseg.maxH);
                            res.put("isLiveHint", dseg.isLive);
                            res.put("frame", "");
                            res.put("note", dseg.hasDrm ? "DRM terdeteksi pada MPD (frame terkunci)" : "Dimensi dari manifest DASH");
                            activity.deliverJsCallback(cbId, res.toString());
                            return;
                        }
                    }
                }

                JSONObject directRes = runMmrRemote(mediaTarget, headers, isLiveHint);
                if (!directRes.optBoolean("ok", false) && isHtml) {
                    JSONObject ogRes = probeGenericOgPreview(finalUrl, headers);
                    if (ogRes != null && ogRes.optBoolean("ok", false)) {
                        activity.deliverJsCallback(cbId, ogRes.toString());
                        return;
                    }
                }
                activity.deliverJsCallback(cbId, directRes.toString());
                return;
            } catch (Exception e) {
                try {
                    res.put("ok", false);
                    res.put("error", e.getMessage());
                } catch (Exception ignored) {}
            } finally {
                if (tempSeg != null && tempSeg.exists()) tempSeg.delete();
            }
            activity.deliverJsCallback(cbId, res.toString());
        });
    }

    private JSONObject probeYouTubePreview(String rawUrl, String videoId, Map<String, String> baseHeaders) {
        JSONObject res = new JSONObject();
        boolean isShorts = rawUrl.toLowerCase(Locale.ROOT).contains("/shorts/");
        boolean isLiveUrl = rawUrl.toLowerCase(Locale.ROOT).contains("/live/");
        int w = isShorts ? 1080 : 1280;
        int h = isShorts ? 1920 : 720;

        // 1. Try decoding real 1 frame from extracted YouTube muxed MP4 or HLS segment
        try {
            JSONObject ext = extractYouTube(rawUrl);
            if (ext.optBoolean("ok", false)) {
                isLiveUrl = isLiveUrl || ext.optBoolean("isLive", false);
                JSONArray arr = ext.optJSONArray("streams");
                if (arr != null && arr.length() > 0) {
                    JSONObject mp4Pick = null;
                    JSONObject hlsPick = null;
                    for (int i = 0; i < arr.length(); i++) {
                        JSONObject st = arr.getJSONObject(i);
                        int sh = st.optInt("height", 0);
                        String stype = st.optString("type", "");
                        if (sh > 0 && st.optString("resolution", "").contains("x")) {
                            String[] rp = st.optString("resolution").split("x");
                            try {
                                int rw = Integer.parseInt(rp[0].trim()), rh = Integer.parseInt(rp[1].trim());
                                if (rw > 0 && rh > 0) { w = rw; h = rh; }
                            } catch (Exception ignored) {}
                        }
                        if (mp4Pick == null && "MP4".equalsIgnoreCase(stype) && sh > 0 && sh <= 720) mp4Pick = st;
                        if (hlsPick == null && stype.toLowerCase(Locale.ROOT).contains("hls")) hlsPick = st;
                    }
                    Map<String, String> mh = new HashMap<>(baseHeaders);
                    if (mp4Pick != null) {
                        if (!mp4Pick.optString("userAgent", "").isEmpty()) mh.put("User-Agent", mp4Pick.optString("userAgent"));
                        JSONObject r1 = runMmrRemote(mp4Pick.optString("url", ""), mh, isLiveUrl);
                        if (r1.optBoolean("ok", false) && !r1.optString("frame", "").isEmpty()) {
                            r1.put("width", w); r1.put("height", h);
                            return r1;
                        }
                    }
                    if (hlsPick != null) {
                        HlsSegmentFetch seg = fetchOneHlsSegmentLocal(hlsPick.optString("url", ""), mh);
                        if (seg != null && seg.file != null && seg.file.exists()) {
                            try {
                                JSONObject r2 = runMmrLocal(seg.file.getAbsolutePath(), isLiveUrl || seg.isLive);
                                if (r2.optBoolean("ok", false) && !r2.optString("frame", "").isEmpty()) return r2;
                            } finally { seg.file.delete(); }
                        }
                    }
                }
            }
        } catch (Exception ignored) {}

        // 2. Fallback: YouTube oEmbed ratio + official HD preview frame (instant & 100% reliable!)
        try {
            Map<String, String> oh = new HashMap<>();
            oh.put("User-Agent", DESKTOP_UA);
            HttpResp oe = doHttp("GET", "https://www.youtube.com/oembed?url=" + URLEncoder.encode("https://www.youtube.com/watch?v=" + videoId, "UTF-8") + "&format=json", oh, null);
            if (oe.code == 200 && oe.text != null && oe.text.trim().startsWith("{")) {
                JSONObject oj = new JSONObject(oe.text);
                int ow = oj.optInt("width", 0), ohh = oj.optInt("height", 0);
                if (ow > 0 && ohh > 0) {
                    if (ohh > ow) { w = 1080; h = 1920; }
                    else { w = 1280; h = Math.max(240, (int) Math.round(1280.0 * ohh / ow)); }
                }
            }
        } catch (Exception ignored) {}

        String[] thumbUrls = isLiveUrl
                ? new String[]{
                    "https://i.ytimg.com/vi/" + videoId + "/maxresdefault_live.jpg",
                    "https://i.ytimg.com/vi/" + videoId + "/hqdefault_live.jpg",
                    "https://i.ytimg.com/vi/" + videoId + "/maxresdefault.jpg",
                    "https://i.ytimg.com/vi/" + videoId + "/hqdefault.jpg"
                }
                : new String[]{
                    "https://i.ytimg.com/vi/" + videoId + "/maxresdefault.jpg",
                    "https://i.ytimg.com/vi/" + videoId + "/sddefault.jpg",
                    "https://i.ytimg.com/vi/" + videoId + "/hqdefault.jpg"
                };

        Map<String, String> th = new HashMap<>();
        th.put("User-Agent", DESKTOP_UA);
        for (String tu : thumbUrls) {
            byte[] img = downloadBytesLimited(tu, th, 2 * 1024 * 1024);
            if (img != null && img.length > 2000) {
                Bitmap bmp = BitmapFactory.decodeByteArray(img, 0, img.length);
                if (bmp != null && bmp.getWidth() > 160) {
                    String frame = bitmapToPreviewDataUrl(bmp);
                    if (!isShorts && bmp.getWidth() >= 1200) { w = bmp.getWidth(); h = bmp.getHeight(); }
                    bmp.recycle();
                    try {
                        res.put("ok", true);
                        res.put("width", w);
                        res.put("height", h);
                        res.put("isLiveHint", isLiveUrl);
                        res.put("isThumbnailFallback", true);
                        res.put("frame", frame);
                        return res;
                    } catch (Exception ignored) {}
                }
                if (bmp != null) bmp.recycle();
            }
        }
        return null;
    }

    private JSONObject probeGenericOgPreview(String pageUrl, Map<String, String> headers) {
        try {
            HttpResp r = doHttp("GET", pageUrl, headers, null);
            if (r.code < 200 || r.code >= 300 || r.text == null) return null;
            String html = r.text;
            Matcher m = Pattern.compile("<meta[^>]+(?:property|name)=\"(?:og:image|twitter:image)\"[^>]+content=\"([^\"]+)\"", Pattern.CASE_INSENSITIVE).matcher(html);
            if (!m.find()) {
                m = Pattern.compile("<meta[^>]+content=\"([^\"]+)\"[^>]+(?:property|name)=\"(?:og:image|twitter:image)\"", Pattern.CASE_INSENSITIVE).matcher(html);
                if (!m.find()) return null;
            }
            String imgUrl = new URL(new URL(r.finalUrl != null ? r.finalUrl : pageUrl), m.group(1).replace("&amp;", "&")).toString();
            byte[] img = downloadBytesLimited(imgUrl, headers, 3 * 1024 * 1024);
            if (img == null || img.length < 500) return null;
            Bitmap bmp = BitmapFactory.decodeByteArray(img, 0, img.length);
            if (bmp == null) return null;
            int w = bmp.getWidth(), h = bmp.getHeight();
            String frame = bitmapToPreviewDataUrl(bmp);
            bmp.recycle();
            JSONObject res = new JSONObject();
            res.put("ok", true);
            res.put("width", w);
            res.put("height", h);
            res.put("isLiveHint", false);
            res.put("isThumbnailFallback", true);
            res.put("frame", frame);
            return res;
        } catch (Exception e) {
            return null;
        }
    }

    private static final java.util.Map<String, String> LOCAL_SITE_COOKIES = new java.util.concurrent.ConcurrentHashMap<>();

    @JavascriptInterface
    public void setLocalSiteCookie(String site, String rawCookie) {
        if (site == null) return;
        String key = site.trim().toLowerCase(Locale.ROOT);
        if (rawCookie == null || rawCookie.trim().isEmpty()) {
            LOCAL_SITE_COOKIES.remove(key);
        } else {
            LOCAL_SITE_COOKIES.put(key, rawCookie.trim());
            injectWebViewCookies(key, rawCookie.trim());
        }
    }

    private void injectWebViewCookies(String site, String raw) {
        try {
            android.webkit.CookieManager cm = android.webkit.CookieManager.getInstance();
            cm.setAcceptCookie(true);
            String defDom = ".tiktok.com";
            if ("youtube".equals(site) || "yt".equals(site)) defDom = ".youtube.com";
            else if ("vidio".equals(site)) defDom = ".vidio.com";
            else if ("x".equals(site) || "twitter".equals(site)) defDom = ".x.com";
            else if ("kick".equals(site)) defDom = ".kick.com";
            else if ("instagram".equals(site) || "ig".equals(site)) defDom = ".instagram.com";
            else if ("facebook".equals(site) || "fb".equals(site)) defDom = ".facebook.com";
            else if ("chzzk".equals(site)) defDom = ".naver.com";

            String s = raw.trim();
            if (s.startsWith("[") || s.startsWith("{")) {
                org.json.JSONArray arr = s.startsWith("[") ? new org.json.JSONArray(s) : new JSONObject(s).optJSONArray("cookies");
                if (arr != null) {
                    for (int i = 0; i < arr.length(); i++) {
                        JSONObject c = arr.optJSONObject(i);
                        if (c == null) continue;
                        String name = c.optString("name", "").trim();
                        if (name.isEmpty()) continue;
                        String val = c.optString("value", "");
                        String dom = c.optString("domain", defDom).trim();
                        if (dom.isEmpty()) dom = defDom;
                        String path = c.optString("path", "/").trim();
                        if (path.isEmpty()) path = "/";
                        applySingleWebCookie(cm, dom, path, name, val);
                    }
                    cm.flush();
                    return;
                }
            }
            boolean anyTab = false;
            String[] lines = s.split("\\r?\\n");
            for (String ln : lines) {
                String t = ln.trim();
                if (t.isEmpty() || t.startsWith("#")) continue;
                String[] p = t.split("\\t");
                if (p.length >= 7) {
                    anyTab = true;
                    String dom = p[0].trim().isEmpty() ? defDom : p[0].trim();
                    String path = p[2].trim().isEmpty() ? "/" : p[2].trim();
                    applySingleWebCookie(cm, dom, path, p[5].trim(), p[6]);
                }
            }
            if (!anyTab && lines.length > 0 && lines[0].contains("=")) {
                for (String kv : lines[0].split(";")) {
                    int eq = kv.indexOf('=');
                    if (eq > 0) {
                        applySingleWebCookie(cm, defDom, "/", kv.substring(0, eq).trim(), kv.substring(eq + 1).trim());
                    }
                }
            }
            cm.flush();
        } catch (Exception ignored) {}
    }

    private void applySingleWebCookie(android.webkit.CookieManager cm, String dom, String path, String name, String val) {
        if (name == null || name.isEmpty()) return;
        String cleanDom = dom.startsWith(".") ? dom.substring(1) : dom;
        String ck = name + "=" + val + "; Path=" + path + (dom.startsWith(".") ? "; Domain=" + dom : "");
        cm.setCookie("https://" + cleanDom, ck);
        if (cleanDom.equalsIgnoreCase("tiktok.com")) {
            cm.setCookie("https://www.tiktok.com", ck);
            cm.setCookie("https://m.tiktok.com", ck);
        }
    }

    private String[] hsHttpGetFollow(String startUrl, String cookieHdr, int maxBytes) throws Exception {
        String cur = startUrl;
        String desktopUa = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
        for (int hop = 0; hop < 7; hop++) {
            java.net.HttpURLConnection conn = (java.net.HttpURLConnection) new java.net.URL(cur).openConnection();
            conn.setInstanceFollowRedirects(false);
            conn.setConnectTimeout(12000);
            conn.setReadTimeout(15000);
            conn.setRequestProperty("User-Agent", desktopUa);
            conn.setRequestProperty("Referer", "https://www.tiktok.com/");
            conn.setRequestProperty("Origin", "https://www.tiktok.com");
            conn.setRequestProperty("Accept-Language", "id-ID,id;q=0.9,en-US;q=0.8");
            if (cookieHdr != null && !cookieHdr.isEmpty()) conn.setRequestProperty("Cookie", cookieHdr);
            int code = conn.getResponseCode();
            if (code == 301 || code == 302 || code == 303 || code == 307 || code == 308) {
                String loc = conn.getHeaderField("Location");
                conn.disconnect();
                if (loc == null || loc.isEmpty()) break;
                cur = new java.net.URL(new java.net.URL(cur), loc).toString();
                continue;
            }
            java.io.InputStream is = (code >= 200 && code < 400) ? conn.getInputStream() : conn.getErrorStream();
            java.io.ByteArrayOutputStream baos = new java.io.ByteArrayOutputStream();
            if (is != null) {
                byte[] buf = new byte[4096];
                int rd, tot = 0;
                while ((rd = is.read(buf)) > 0) {
                    int take = Math.min(rd, maxBytes - tot);
                    if (take > 0) baos.write(buf, 0, take);
                    tot += rd;
                    if (tot >= maxBytes) break;
                }
                is.close();
            }
            conn.disconnect();
            return new String[]{ String.valueOf(code), cur, baos.toString("UTF-8") };
        }
        return new String[]{ "0", cur, "" };
    }

    @JavascriptInterface
    public String resolveTiktokLive(String rawUrl) {
        JSONObject out = new JSONObject();
        try {
            out.put("ok", false);
            if (rawUrl == null || rawUrl.trim().isEmpty()) {
                out.put("error", "URL kosong");
                return out.toString();
            }
            String u = rawUrl.trim();
            String ck = parseLocalCookieHeader(LOCAL_SITE_COOKIES.get("tiktok"), "tiktok");
            String user = "";
            java.util.regex.Matcher mu = java.util.regex.Pattern.compile("/@([^/?#]+)").matcher(u);
            if (mu.find()) {
                user = mu.group(1);
            } else {
                String[] r1 = hsHttpGetFollow(u, ck, 120000);
                String fu = r1[1];
                String bd = r1[2];
                java.util.regex.Matcher m2 = java.util.regex.Pattern.compile("/@([^/?#]+)").matcher(fu);
                if (m2.find()) user = m2.group(1);
                else {
                    java.util.regex.Matcher m3 = java.util.regex.Pattern.compile("\"uniqueId\"\\s*:\\s*\"([^\"]+)\"").matcher(bd);
                    if (m3.find()) user = m3.group(1);
                    else {
                        java.util.regex.Matcher m4 = java.util.regex.Pattern.compile("tiktok\\.com/@([^/?#\"\\\\]+)").matcher(bd);
                        if (m4.find()) user = m4.group(1);
                    }
                }
            }
            if (user.isEmpty()) {
                out.put("error", "Username TikTok tidak ditemukan dari link pendek");
                return out.toString();
            }
            out.put("user", user);
            String api = "https://www.tiktok.com/api-live/user/room/?aid=1988&sourceType=54&uniqueId=" + java.net.URLEncoder.encode(user, "UTF-8");
            String[] attempts = (ck != null && !ck.isEmpty()) ? new String[]{ ck, "" } : new String[]{ "" };
            String lastErr = "";
            for (int a = 0; a < attempts.length; a++) {
                String[] r2 = hsHttpGetFollow(api, attempts[a], 600000);
                JSONObject j;
                try {
                    j = new JSONObject(r2[2]);
                } catch (Exception ex) {
                    lastErr = "Respon bukan JSON (HTTP " + r2[0] + ")";
                    continue;
                }
                JSONObject data = j.optJSONObject("data");
                JSONObject lr = data != null ? data.optJSONObject("liveRoom") : null;
                int roomStatus = lr != null ? lr.optInt("status", -1) : -1;
                out.put("roomStatus", roomStatus);
                JSONObject sdo = lr != null ? lr.optJSONObject("streamData") : null;
                JSONObject pd = sdo != null ? sdo.optJSONObject("pull_data") : null;
                String rawSd = pd != null ? pd.optString("stream_data", "") : "";
                if (rawSd.isEmpty()) {
                    String rid = lr != null ? lr.optString("roomId", "") : "";
                    if ((rid == null || rid.isEmpty() || "0".equals(rid)) && data != null) {
                        JSONObject uo = data.optJSONObject("user");
                        rid = uo != null ? uo.optString("roomId", "") : data.optString("roomId", "");
                    }
                    if (rid != null && !rid.isEmpty() && !"0".equals(rid)) {
                        try {
                            String wcApi = "https://webcast.tiktok.com/webcast/room/info/?aid=1988&room_id=" + java.net.URLEncoder.encode(rid, "UTF-8");
                            String[] rWc = hsHttpGetFollow(wcApi, attempts[a], 600000);
                            JSONObject jWc = new JSONObject(rWc[2]);
                            JSONObject dWc = jWc.optJSONObject("data");
                            JSONObject su = dWc != null ? dWc.optJSONObject("stream_url") : null;
                            JSONObject lcsd = su != null ? su.optJSONObject("live_core_sdk_data") : null;
                            JSONObject pd2 = lcsd != null ? lcsd.optJSONObject("pull_data") : null;
                            if (pd2 != null) rawSd = pd2.optString("stream_data", "");
                        } catch (Exception ignored) {}
                    }
                }
                if (rawSd.isEmpty()) {
                    lastErr = "room_status=" + roomStatus + " (butuh cookie TikTok / offline)";
                    continue;
                }
                JSONObject sdData = new JSONObject(rawSd).optJSONObject("data");
                if (sdData == null) continue;
                String[] order = new String[]{ "origin", "uhd_60", "uhd", "hd_60", "hd", "sd2", "sd1", "sd", "ld" };
                java.util.List<String> keys = new java.util.ArrayList<>();
                for (String k : order) if (sdData.has(k)) keys.add(k);
                java.util.Iterator<String> it = sdData.keys();
                while (it.hasNext()) {
                    String k = it.next();
                    if (!keys.contains(k) && !"ao".equals(k)) keys.add(k);
                }
                String bestH264Hls = "", bestH264Qual = "";
                String bestHls = "", bestHlsQual = "", bestHlsCodec = "";
                String bestFlv = "", bestFlvQual = "";
                org.json.JSONArray variants = new org.json.JSONArray();
                for (String q : keys) {
                    JSONObject qObj = sdData.optJSONObject(q);
                    JSONObject mn = qObj != null ? qObj.optJSONObject("main") : null;
                    if (mn == null) continue;
                    String hls = mn.optString("hls", "").trim();
                    String flv = mn.optString("flv", "").trim();
                    String vc = "?";
                    try {
                        JSONObject sp = new JSONObject(mn.optString("sdk_params", "{}"));
                        vc = sp.optString("VCodec", sp.optString("vcodec", "?"));
                    } catch (Exception ignored) {}
                    if (!hls.isEmpty()) {
                        JSONObject item = new JSONObject();
                        item.put("label", q.toUpperCase(Locale.ROOT) + " (HLS • " + vc + ")");
                        item.put("url", hls);
                        item.put("codec", vc);
                        item.put("proto", "hls");
                        variants.put(item);
                        if (bestHls.isEmpty()) { bestHls = hls; bestHlsQual = q; bestHlsCodec = vc; }
                        if (bestH264Hls.isEmpty() && (vc.toLowerCase(Locale.ROOT).contains("264") || vc.toLowerCase(Locale.ROOT).contains("avc"))) {
                            bestH264Hls = hls; bestH264Qual = q;
                        }
                    }
                    if (!flv.isEmpty()) {
                        JSONObject item = new JSONObject();
                        item.put("label", q.toUpperCase(Locale.ROOT) + " (FLV • " + vc + ")");
                        item.put("url", flv);
                        item.put("codec", vc);
                        item.put("proto", "flv");
                        variants.put(item);
                        if (bestFlv.isEmpty()) { bestFlv = flv; bestFlvQual = q; }
                    }
                }
                String chosenUrl = !bestH264Hls.isEmpty() ? bestH264Hls : (!bestHls.isEmpty() ? bestHls : bestFlv);
                String chosenQual = !bestH264Hls.isEmpty() ? bestH264Qual : (!bestHls.isEmpty() ? bestHlsQual : bestFlvQual);
                String chosenCodec = !bestH264Hls.isEmpty() ? "h264" : (!bestHls.isEmpty() ? bestHlsCodec : "flv");
                if (!chosenUrl.isEmpty()) {
                    out.put("ok", true);
                    out.put("url", chosenUrl);
                    out.put("bestH264Hls", bestH264Hls);
                    out.put("bestHls", bestHls);
                    out.put("bestFlv", bestFlv);
                    out.put("quality", chosenQual);
                    out.put("vcodec", chosenCodec);
                    out.put("usedCookie", !attempts[a].isEmpty());
                    out.put("variants", variants);
                    return out.toString();
                }
            }
            out.put("error", lastErr.isEmpty() ? "Stream TikTok tidak ditemukan" : lastErr);
        } catch (Exception e) {
            try { out.put("error", e.getMessage() != null ? e.getMessage() : e.toString()); } catch (Exception ignored) {}
        }
        return out.toString();
    }

    private String parseLocalCookieHeader(String raw, String domainFilter) {
        if (raw == null) return "";
        String s = raw.trim();
        if (s.isEmpty()) return "";
        if (s.startsWith("[") || s.startsWith("{")) {
            try {
                org.json.JSONArray arr = s.startsWith("[")
                        ? new org.json.JSONArray(s)
                        : new JSONObject(s).optJSONArray("cookies");
                if (arr != null) {
                    StringBuilder sb = new StringBuilder();
                    for (int i = 0; i < arr.length(); i++) {
                        JSONObject c = arr.optJSONObject(i);
                        if (c == null) continue;
                        String name = c.optString("name", "");
                        if (name.isEmpty()) continue;
                        String dom = c.optString("domain", "").toLowerCase(Locale.ROOT);
                        if (domainFilter != null && !domainFilter.isEmpty() && !dom.isEmpty() && !dom.contains(domainFilter)) continue;
                        if (sb.length() > 0) sb.append("; ");
                        sb.append(name).append("=").append(c.optString("value", ""));
                    }
                    if (sb.length() > 0) return sb.toString();
                }
            } catch (Exception ignored) {}
        }
        StringBuilder sb = new StringBuilder();
        String[] lines = s.split("\r?\n");
        for (String ln : lines) {
            String t = ln.trim();
            if (t.isEmpty() || t.startsWith("#")) continue;
            String[] p = t.split("\t");
            if (p.length >= 7) {
                String dom = p[0].toLowerCase(Locale.ROOT);
                if (domainFilter != null && !domainFilter.isEmpty() && !dom.isEmpty() && !dom.contains(domainFilter)) continue;
                if (sb.length() > 0) sb.append("; ");
                sb.append(p[5]).append("=").append(p[6]);
            }
        }
        if (sb.length() > 0) return sb.toString();
        String first = lines.length > 0 ? lines[0].trim() : "";
        if (first.contains("=") && !first.contains("\t")) return first;
        return "";
    }

    private String getLocalSiteCookieHeader(String url) {
        if (url == null) return "";
        String low = url.toLowerCase(Locale.ROOT);
        if (low.contains("tiktok.com") || low.contains("tiktokcdn") || low.contains("tiktokv.com")) {
            return parseLocalCookieHeader(LOCAL_SITE_COOKIES.get("tiktok"), "tiktok");
        }
        return "";
    }

    private Map<String, String> buildProbeHeaders(String url, String headersJson) {
        Map<String, String> headers = new HashMap<>();
        headers.put("User-Agent", CHROME_UA);
        try {
            if (headersJson != null && !headersJson.isEmpty()) {
                JSONObject hj = new JSONObject(headersJson);
                if (!hj.optString("referer", "").isEmpty()) headers.put("Referer", hj.optString("referer"));
                if (!hj.optString("origin", "").isEmpty()) headers.put("Origin", hj.optString("origin"));
                if (!hj.optString("userAgent", "").isEmpty()) headers.put("User-Agent", hj.optString("userAgent"));
                if (!hj.optString("cookie", "").isEmpty()) headers.put("Cookie", hj.optString("cookie"));
            }
        } catch (Exception ignored) {}
        String low = url.toLowerCase(Locale.ROOT);
        if (!headers.containsKey("Referer")) {
            if (low.contains("pstatic.net") || low.contains("chzzk.naver.com")) {
                headers.put("Referer", "https://chzzk.naver.com/");
                headers.put("Origin", "https://chzzk.naver.com");
            } else if (low.contains("bilivideo") || low.contains("bilibili.com")) {
                headers.put("Referer", "https://www.bilibili.com/");
                headers.put("Origin", "https://www.bilibili.com");
            } else if (low.contains("vidio.com") || low.contains("vidio-com")) {
                headers.put("Referer", "https://www.vidio.com/");
                headers.put("Origin", "https://www.vidio.com");
            } else if (low.contains("tiktokcdn") || low.contains("tiktok.com") || low.contains("tiktokv.com")) {
                headers.put("Referer", "https://www.tiktok.com/");
                headers.put("Origin", "https://www.tiktok.com");
            } else if (low.contains("kick.com") || low.contains("live-video.net")) {
                headers.put("Referer", "https://kick.com/");
                headers.put("Origin", "https://kick.com");
            } else if (low.contains("ttvnw.net") || low.contains("twitch.tv")) {
                headers.put("Referer", "https://www.twitch.tv/");
                headers.put("Origin", "https://www.twitch.tv");
            } else if (low.contains("twimg.com") || low.contains("pscp.tv") || low.contains("x.com")) {
                headers.put("Referer", "https://x.com/");
                headers.put("Origin", "https://x.com");
            } else if (low.contains("instagram.com") || low.contains("cdninstagram.com")) {
                headers.put("Referer", "https://www.instagram.com/");
                headers.put("Origin", "https://www.instagram.com");
            } else if (low.contains("facebook.com") || low.contains("fbcdn.net")) {
                headers.put("Referer", "https://www.facebook.com/");
                headers.put("Origin", "https://www.facebook.com");
            } else {
                try {
                    URL u = new URL(url);
                    String origin = u.getProtocol() + "://" + u.getHost();
                    headers.put("Referer", origin + "/");
                    headers.put("Origin", origin);
                } catch (Exception ignored) {}
            }
        }
        if (!headers.containsKey("Cookie")) {
            String lc = getLocalSiteCookieHeader(url);
            if (!lc.isEmpty()) headers.put("Cookie", lc);
        }
        return headers;
    }

    private static class HlsSegmentFetch {
        File file;
        boolean isLive;
    }

    private HlsSegmentFetch fetchOneHlsSegmentLocal(String m3u8Url, Map<String, String> headers) {
        try {
            HttpResp r = doHttp("GET", m3u8Url, headers, null);
            if (r.code < 200 || r.code >= 300 || r.text == null || !r.text.contains("#EXTM3U")) return null;
            String baseUrl = r.finalUrl != null ? r.finalUrl : m3u8Url;
            String txt = r.text;

            // If Master playlist, follow the first variant
            if (txt.contains("#EXT-X-STREAM-INF")) {
                String[] lines = txt.split("\\r?\\n");
                for (int i = 0; i < lines.length; i++) {
                    if (lines[i].trim().startsWith("#EXT-X-STREAM-INF")) {
                        for (int j = i + 1; j < lines.length; j++) {
                            String cand = lines[j].trim();
                            if (!cand.isEmpty() && !cand.startsWith("#")) {
                                String subUrl = new URL(new URL(baseUrl), cand).toString();
                                HttpResp r2 = doHttp("GET", subUrl, headers, null);
                                if (r2.code >= 200 && r2.code < 300 && r2.text != null) {
                                    txt = r2.text;
                                    baseUrl = r2.finalUrl != null ? r2.finalUrl : subUrl;
                                }
                                break;
                            }
                        }
                        break;
                    }
                }
            }

            boolean isLive = !txt.contains("#EXT-X-ENDLIST");
            String initUri = null;
            String segUri = null;
            for (String rawLn : txt.split("\\r?\\n")) {
                String ln = rawLn.trim();
                if (ln.startsWith("#EXT-X-MAP:")) {
                    String u = extractAttr(ln, "URI");
                    if (u != null && !u.isEmpty()) initUri = new URL(new URL(baseUrl), u).toString();
                } else if (!ln.isEmpty() && !ln.startsWith("#")) {
                    segUri = new URL(new URL(baseUrl), ln).toString();
                }
            }
            if (segUri == null) return null;

            File outFile = new File(activity.getCacheDir(), "probe_seg_" + System.currentTimeMillis() + (initUri != null ? ".mp4" : ".ts"));
            try (FileOutputStream fos = new FileOutputStream(outFile)) {
                if (initUri != null) {
                    byte[] initBytes = downloadBytesLimited(initUri, headers, 1024 * 1024);
                    if (initBytes != null) fos.write(initBytes);
                }
                byte[] segBytes = downloadBytesLimited(segUri, headers, 3 * 1024 * 1024);
                if (segBytes == null || segBytes.length == 0) {
                    outFile.delete();
                    return null;
                }
                fos.write(segBytes);
            }
            HlsSegmentFetch res = new HlsSegmentFetch();
            res.file = outFile;
            res.isLive = isLive;
            return res;
        } catch (Exception e) {
            return null;
        }
    }

    private static class DashSegmentFetch {
        File file;
        boolean isLive;
        int maxW;
        int maxH;
        boolean hasDrm;
    }

    private DashSegmentFetch fetchOneDashSegmentLocal(String mpdUrl, Map<String, String> headers) {
        try {
            HttpResp r = doHttp("GET", mpdUrl, headers, null);
            if (r.code < 200 || r.code >= 300 || r.text == null || !r.text.contains("<MPD")) return null;
            String xml = r.text;
            String baseUrl = r.finalUrl != null ? r.finalUrl : mpdUrl;
            String mpdQuery = "";
            int qIdx = baseUrl.indexOf('?');
            if (qIdx >= 0) mpdQuery = baseUrl.substring(qIdx);

            DashSegmentFetch out = new DashSegmentFetch();
            out.isLive = xml.toLowerCase(Locale.ROOT).contains("type=\"dynamic\"");
            String lowXml = xml.toLowerCase(Locale.ROOT);
            out.hasDrm = lowXml.contains("contentprotection") && (lowXml.contains("widevine") || lowXml.contains("edef8ba9") || lowXml.contains("cenc"));

            String vidSection = xml;
            Matcher asM = Pattern.compile("<AdaptationSet[^>]*?(?:mimeType=\"video/|contentType=\"video\")[^>]*?>[\\s\\S]*?</AdaptationSet>", Pattern.CASE_INSENSITIVE).matcher(xml);
            if (asM.find()) vidSection = asM.group(0);

            String baseTagUrl = baseUrl;
            Matcher buM = Pattern.compile("<BaseURL>([^<]+)</BaseURL>").matcher(vidSection);
            if (buM.find()) baseTagUrl = new URL(new URL(baseUrl), buM.group(1).trim().replace("&amp;", "&")).toString();

            Matcher repM = Pattern.compile("<Representation([^>]+)>").matcher(vidSection);
            String pickId = "";
            int pickH = 99999;
            String pickBw = "";
            while (repM.find()) {
                String attrs = repM.group(1);
                String wS = extractAttr(attrs, "width");
                String hS = extractAttr(attrs, "height");
                String idS = extractAttr(attrs, "id");
                String bwS = extractAttr(attrs, "bandwidth");
                int rw = 0, rh = 0;
                try { if (wS != null) rw = Integer.parseInt(wS); if (hS != null) rh = Integer.parseInt(hS); } catch (Exception ignored) {}
                if (rw > out.maxW) out.maxW = rw;
                if (rh > out.maxH) out.maxH = rh;
                if (idS != null && rh > 0 && rh < pickH) {
                    pickH = rh; pickId = idS; pickBw = bwS != null ? bwS : "";
                }
            }

            Matcher stM = Pattern.compile("<SegmentTemplate([^>]+)>([\\s\\S]*?)</SegmentTemplate>|<SegmentTemplate([^/>]+)/>").matcher(vidSection);
            if (!stM.find()) return out;
            String stAttrs = stM.group(1) != null ? stM.group(1) : stM.group(3);
            String stInner = stM.group(2) != null ? stM.group(2) : "";
            String initTpl = extractAttr(stAttrs, "initialization");
            String mediaTpl = extractAttr(stAttrs, "media");
            String startNumStr = extractAttr(stAttrs, "startNumber");
            long segNum = 1L;
            try { if (startNumStr != null) segNum = Long.parseLong(startNumStr); } catch (Exception ignored) {}

            long lastTime = 0L;
            long countSegs = 0L;
            Matcher sM = Pattern.compile("<S([^/>]+)/?>").matcher(stInner);
            long curT = 0L;
            while (sM.find()) {
                String sa = sM.group(1);
                String tS = extractAttr(sa, "t");
                String dS = extractAttr(sa, "d");
                String rS = extractAttr(sa, "r");
                if (tS != null) try { curT = Long.parseLong(tS); } catch (Exception ignored) {}
                long dVal = 0L, rVal = 0L;
                if (dS != null) try { dVal = Long.parseLong(dS); } catch (Exception ignored) {}
                if (rS != null) try { rVal = Long.parseLong(rS); } catch (Exception ignored) {}
                if (rVal < 0) rVal = 0;
                lastTime = curT + (dVal * rVal);
                curT = lastTime + dVal;
                countSegs += (rVal + 1);
            }
            if (countSegs > 0) segNum = segNum + countSegs - 1;

            if (initTpl == null || mediaTpl == null) return out;
            String initRel = initTpl.replace("&amp;", "&").replace("$RepresentationID$", pickId).replace("$Bandwidth$", pickBw);
            String mediaRel = mediaTpl.replace("&amp;", "&").replace("$RepresentationID$", pickId).replace("$Bandwidth$", pickBw)
                    .replace("$Number$", String.valueOf(segNum)).replace("$Time$", String.valueOf(lastTime));
            mediaRel = mediaRel.replaceAll("\\$Number%0?(\\d+)d\\$", String.valueOf(segNum));

            String initUrl = new URL(new URL(baseTagUrl), initRel).toString();
            String mediaUrl = new URL(new URL(baseTagUrl), mediaRel).toString();

            byte[] initBytes = downloadBytesLimited(initUrl, headers, 1024 * 1024);
            if ((initBytes == null || initBytes.length == 0) && !mpdQuery.isEmpty() && !initUrl.contains("?")) {
                initBytes = downloadBytesLimited(initUrl + mpdQuery, headers, 1024 * 1024);
            }
            byte[] segBytes = downloadBytesLimited(mediaUrl, headers, 3 * 1024 * 1024);
            if ((segBytes == null || segBytes.length == 0) && !mpdQuery.isEmpty() && !mediaUrl.contains("?")) {
                segBytes = downloadBytesLimited(mediaUrl + mpdQuery, headers, 3 * 1024 * 1024);
            }
            if (initBytes != null && initBytes.length > 0 && segBytes != null && segBytes.length > 0) {
                File outFile = new File(activity.getCacheDir(), "probe_dash_" + System.currentTimeMillis() + ".mp4");
                try (FileOutputStream fos = new FileOutputStream(outFile)) {
                    fos.write(initBytes);
                    fos.write(segBytes);
                }
                out.file = outFile;
            }
            return out;
        } catch (Exception e) {
            return null;
        }
    }

    private JSONObject runMmrLocal(String filePath, boolean isLiveHint) {
        MediaMetadataRetriever mmr = new MediaMetadataRetriever();
        try {
            mmr.setDataSource(filePath);
            return extractMmrResult(mmr, isLiveHint);
        } catch (Exception e) {
            JSONObject err = new JSONObject();
            try { err.put("ok", false); err.put("error", e.getMessage()); } catch (Exception ignored) {}
            return err;
        } finally {
            try { mmr.release(); } catch (Exception ignored) {}
        }
    }

    private JSONObject runMmrRemote(String url, Map<String, String> headers, boolean isLiveHint) {
        MediaMetadataRetriever mmr = new MediaMetadataRetriever();
        try {
            mmr.setDataSource(url, headers);
            return extractMmrResult(mmr, isLiveHint || url.contains(".m3u8") || url.contains(".mpd"));
        } catch (Exception e) {
            JSONObject err = new JSONObject();
            try { err.put("ok", false); err.put("error", "Frame HP gagal (" + e.getMessage() + "). Coba tombol 🧪 Tes Server untuk ambil 1 frame langsung dari runner!"); } catch (Exception ignored) {}
            return err;
        } finally {
            try { mmr.release(); } catch (Exception ignored) {}
        }
    }

    private JSONObject extractMmrResult(MediaMetadataRetriever mmr, boolean isLiveHint) throws Exception {
        String wStr = mmr.extractMetadata(MediaMetadataRetriever.METADATA_KEY_VIDEO_WIDTH);
        String hStr = mmr.extractMetadata(MediaMetadataRetriever.METADATA_KEY_VIDEO_HEIGHT);
        String rotStr = mmr.extractMetadata(MediaMetadataRetriever.METADATA_KEY_VIDEO_ROTATION);
        String durStr = mmr.extractMetadata(MediaMetadataRetriever.METADATA_KEY_DURATION);

        int w = wStr != null ? Integer.parseInt(wStr) : 0;
        int h = hStr != null ? Integer.parseInt(hStr) : 0;
        int rot = rotStr != null ? Integer.parseInt(rotStr) : 0;
        if (rot == 90 || rot == 270) { int tmp = w; w = h; h = tmp; }
        long durMs = durStr != null ? Long.parseLong(durStr) : 0;

        Bitmap bmp = null;
        try {
            if (Build.VERSION.SDK_INT >= 27) {
                bmp = mmr.getScaledFrameAtTime(500000L, MediaMetadataRetriever.OPTION_CLOSEST_SYNC, 320, 180);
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
            if (w == 0 || h == 0) { w = bmp.getWidth(); h = bmp.getHeight(); }
            frameDataUrl = bitmapToPreviewDataUrl(bmp);
            bmp.recycle();
        }
        JSONObject res = new JSONObject();
        res.put("ok", w > 0 && h > 0);
        res.put("width", w);
        res.put("height", h);
        res.put("durationSec", durMs / 1000.0);
        res.put("isLiveHint", isLiveHint || durMs <= 0);
        res.put("frame", frameDataUrl);
        return res;
    }

    private String bitmapToPreviewDataUrl(Bitmap bmp) {
        int tw = Math.min(320, Math.max(1, bmp.getWidth()));
        int th = Math.max(1, (int) ((long) bmp.getHeight() * tw / Math.max(1, bmp.getWidth())));
        Bitmap scaled = (tw != bmp.getWidth() || th != bmp.getHeight()) ? Bitmap.createScaledBitmap(bmp, tw, th, true) : bmp;
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        scaled.compress(Bitmap.CompressFormat.JPEG, 58, baos);
        if (scaled != bmp) scaled.recycle();
        return "data:image/jpeg;base64," + Base64.encodeToString(baos.toByteArray(), Base64.NO_WRAP);
    }

    private HttpURLConnection openFollowingRedirects(String urlStr, Map<String, String> headers, int timeoutMs) throws Exception {
        String current = urlStr;
        for (int hops = 0; hops < 6; hops++) {
            URL u = new URL(current);
            HttpURLConnection c = (HttpURLConnection) u.openConnection();
            c.setRequestMethod("GET");
            c.setConnectTimeout(timeoutMs);
            c.setReadTimeout(timeoutMs);
            c.setInstanceFollowRedirects(false);
            if (headers != null) {
                for (Map.Entry<String, String> e : headers.entrySet()) {
                    if (e.getValue() != null && !e.getValue().isEmpty()) c.setRequestProperty(e.getKey(), e.getValue());
                }
            }
            int code = c.getResponseCode();
            if (code == 301 || code == 302 || code == 303 || code == 307 || code == 308) {
                String loc = c.getHeaderField("Location");
                c.disconnect();
                if (loc == null || loc.isEmpty()) return null;
                current = new URL(u, loc).toString();
                continue;
            }
            return c;
        }
        return null;
    }

    private byte[] downloadBytesLimited(String urlStr, Map<String, String> headers, int maxBytes) {
        HttpURLConnection c = null;
        try {
            c = openFollowingRedirects(urlStr, headers, 15000);
            if (c == null) return null;
            int code = c.getResponseCode();
            if (code < 200 || code >= 300) return null;
            try (InputStream is = c.getInputStream()) {
                ByteArrayOutputStream baos = new ByteArrayOutputStream();
                byte[] buf = new byte[8192];
                int n, total = 0;
                while ((n = is.read(buf)) != -1 && total < maxBytes) {
                    int take = Math.min(n, maxBytes - total);
                    baos.write(buf, 0, take);
                    total += take;
                }
                return baos.toByteArray();
            }
        } catch (Exception e) {
            return null;
        } finally {
            if (c != null) c.disconnect();
        }
    }

    // =========================================================================
    // UNIVERSAL STREAM & QUALITY EXTRACTOR (YouTube, TikTok, Kick, Twitch, HLS, DASH, Generic)
    // =========================================================================
    @JavascriptInterface
    public void extractStreamAsync(final String cbId, final String rawUrl) {
        executor.execute(() -> {
            JSONObject res = extractStreamInternal(rawUrl);
            activity.deliverJsCallback(cbId, res.toString());
        });
    }

    private JSONObject extractStreamInternal(String rawUrl) {
        try {
            String url = rawUrl != null ? rawUrl.trim() : "";
            if (!url.startsWith("http://") && !url.startsWith("https://")) url = "https://" + url;
            String low = url.toLowerCase(Locale.ROOT);
            if (low.contains("youtube.com") || low.contains("youtu.be")) return extractYouTube(url);
            if (low.contains("tiktok.com")) return extractTikTok(url);
            if (low.contains("kick.com")) return extractKick(url);
            if (low.contains("twitch.tv")) return extractTwitch(url);
            if (low.contains(".m3u8") || low.contains("hls_playlist")) return extractHlsDirect(url, null, "HLS", url, false);
            if (low.contains(".mpd")) return extractDashDirect(url, null);
            return extractGenericPage(url);
        } catch (Exception e) {
            JSONObject res = new JSONObject();
            try {
                res.put("ok", false);
                res.put("needsSniffer", true);
                res.put("error", "Gagal ekstrak: " + e.getMessage());
            } catch (Exception ignored) {}
            return res;
        }
    }

    private static class HttpResp {
        int code;
        String text;
        String finalUrl;
        String contentType;
    }

    private HttpResp doHttp(String method, String urlStr, Map<String, String> headers, String body) throws Exception {
        String currentUrl = urlStr;
        for (int hops = 0; hops < 6; hops++) {
            URL u = new URL(currentUrl);
            HttpURLConnection conn = (HttpURLConnection) u.openConnection();
            conn.setRequestMethod(method);
            conn.setConnectTimeout(15000);
            conn.setReadTimeout(20000);
            conn.setInstanceFollowRedirects(false);
            if (headers != null) {
                for (Map.Entry<String, String> e : headers.entrySet()) {
                    if (e.getValue() != null && !e.getValue().isEmpty()) conn.setRequestProperty(e.getKey(), e.getValue());
                }
            }
            if (body != null && "POST".equalsIgnoreCase(method)) {
                conn.setDoOutput(true);
                try (OutputStream os = conn.getOutputStream()) { os.write(body.getBytes(StandardCharsets.UTF_8)); }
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
            String ctype = conn.getContentType() != null ? conn.getContentType().toLowerCase(Locale.ROOT) : "";
            InputStream is = (code >= 200 && code < 400) ? conn.getInputStream() : conn.getErrorStream();
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            if (is != null) {
                int cap = (ctype.startsWith("video/") || ctype.startsWith("audio/") || ctype.startsWith("image/") || ctype.contains("octet-stream")) ? 4096 : 2097152;
                byte[] buf = new byte[8192];
                int n, total = 0;
                while ((n = is.read(buf)) != -1 && total < cap) {
                    baos.write(buf, 0, Math.min(n, cap - total));
                    total += n;
                }
                is.close();
            }
            conn.disconnect();
            HttpResp resp = new HttpResp();
            resp.code = code;
            resp.text = baos.toString("UTF-8");
            resp.finalUrl = currentUrl;
            resp.contentType = ctype;
            return resp;
        }
        HttpResp resp = new HttpResp();
        resp.code = 0; resp.text = ""; resp.finalUrl = currentUrl; resp.contentType = "";
        return resp;
    }

    private JSONObject extractYouTube(String rawUrl) throws Exception {
        JSONObject out = new JSONObject();
        out.put("platform", "YouTube"); out.put("originalUrl", rawUrl); out.put("ipLocked", true);
        String videoId = extractYouTubeId(rawUrl);
        if (videoId == null) {
            out.put("ok", false); out.put("needsSniffer", true);
            out.put("error", "Video ID YouTube tidak dikenali dari link ini.");
            return out;
        }
        JSONObject playerJson = null;
        String usedClient = "";
        String usedUa = DESKTOP_UA;
        String[][] clients = new String[][]{
            {"VISIONOS", "0.1", "visionOS", "2.0", "Apple", "RealityDevice14,1", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15"},
            {"IOS", "20.10.4", "iPhone", "18.3.2.22D82", "Apple", "iPhone16,2", "com.google.ios.youtube/20.10.4 (iPhone16,2; U; CPU iOS 18_3_2 like Mac OS X;)"},
            {"ANDROID", "20.10.38", "Android", "14", "Google", "Pixel 8", "com.google.android.youtube/20.10.38 (Linux; U; Android 14) gzip"},
            {"MWEB", "2.20250311.01.00", "Android", "14", "Google", "Pixel 8", CHROME_UA},
            {"TVHTML5_SIMPLY_EMBEDDED_PLAYER", "2.0", "Web", "2.0", "Generic", "TV", DESKTOP_UA}
        };
        for (String[] c : clients) {
            try {
                JSONObject clientObj = new JSONObject();
                clientObj.put("clientName", c[0]); clientObj.put("clientVersion", c[1]);
                clientObj.put("osName", c[2]); clientObj.put("osVersion", c[3]);
                clientObj.put("deviceMake", c[4]); clientObj.put("deviceModel", c[5]);
                clientObj.put("hl", "en"); clientObj.put("gl", "US");
                if ("ANDROID".equals(c[0])) clientObj.put("androidSdkVersion", 34);
                JSONObject reqBody = new JSONObject();
                reqBody.put("videoId", videoId);
                reqBody.put("context", new JSONObject().put("client", clientObj));
                reqBody.put("contentCheckOk", true); reqBody.put("racyCheckOk", true);
                Map<String, String> h = new HashMap<>();
                h.put("Content-Type", "application/json"); h.put("User-Agent", c[6]); h.put("Origin", "https://www.youtube.com");
                HttpResp r = doHttp("POST", "https://www.youtube.com/youtubei/v1/player?prettyPrint=false", h, reqBody.toString());
                if (r.code == 200 && r.text != null && !r.text.isEmpty()) {
                    JSONObject pj = new JSONObject(r.text);
                    JSONObject sd = pj.optJSONObject("streamingData");
                    if (sd != null && (sd.has("hlsManifestUrl") || hasDirectFormatUrl(sd))) {
                        playerJson = pj; usedClient = c[0]; usedUa = c[6]; break;
                    }
                }
            } catch (Exception ignored) {}
        }
        if (playerJson == null) {
            try {
                Map<String, String> h = new HashMap<>();
                h.put("User-Agent", DESKTOP_UA); h.put("Accept-Language", "en-US,en;q=0.9");
                HttpResp r = doHttp("GET", "https://www.youtube.com/watch?v=" + videoId + "&bpctr=9999999999&has_verified=1", h, null);
                if (r.code == 200 && r.text != null) {
                    String jsonStr = extractJsonObjectAfter(r.text, "ytInitialPlayerResponse");
                    if (jsonStr != null) {
                        JSONObject pj = new JSONObject(jsonStr);
                        if (pj.has("streamingData")) { playerJson = pj; usedClient = "WEB-HTML"; }
                    }
                }
            } catch (Exception ignored) {}
        }
        if (playerJson == null || !playerJson.has("streamingData")) {
            out.put("ok", false); out.put("needsSniffer", true);
            out.put("error", "YouTube meminta verifikasi/login pada link ini. Coba lewat Web Sniffer.");
            return out;
        }
        JSONObject details = playerJson.optJSONObject("videoDetails");
        String title = details != null ? details.optString("title", "YouTube Video") : "YouTube Video";
        boolean isLive = details != null && (details.optBoolean("isLive", false) || details.optBoolean("isLiveContent", false));
        JSONObject sd = playerJson.getJSONObject("streamingData");
        List<JSONObject> items = new ArrayList<>();
        Set<String> seenKeys = new HashSet<>();

        String hlsUrl = sd.optString("hlsManifestUrl", "");
        if (!hlsUrl.isEmpty()) {
            Map<String, String> hh = new HashMap<>(); hh.put("User-Agent", DESKTOP_UA);
            JSONObject hlsRes = extractHlsDirect(hlsUrl, hh, "YouTube", rawUrl, true);
            if (hlsRes.optBoolean("ok", false)) {
                isLive = isLive || hlsRes.optBoolean("isLive", false);
                JSONArray hlsArr = hlsRes.optJSONArray("streams");
                if (hlsArr != null) {
                    for (int i = 0; i < hlsArr.length(); i++) {
                        JSONObject it = hlsArr.getJSONObject(i);
                        it.put("ipLocked", true); it.put("originalUrl", rawUrl);
                        items.add(it);
                        seenKeys.add("hls_" + it.optInt("height", 0) + "_" + it.optInt("fps", 0));
                    }
                }
            }
        }
        String bestAudioUrl = ""; int bestAudioBitrate = 0;
        JSONArray adaptive = sd.optJSONArray("adaptiveFormats");
        List<JSONObject> audioOnlyItems = new ArrayList<>();
        if (adaptive != null) {
            for (int i = 0; i < adaptive.length(); i++) {
                JSONObject f = adaptive.getJSONObject(i);
                String u = f.optString("url", ""), mime = f.optString("mimeType", "");
                if (u.isEmpty() || !mime.startsWith("audio/")) continue;
                int br = f.optInt("bitrate", 0);
                boolean isM4a = mime.contains("mp4a");
                if (br + (isM4a ? 100000 : 0) > bestAudioBitrate) { bestAudioBitrate = br + (isM4a ? 100000 : 0); bestAudioUrl = u; }
                JSONObject aItem = new JSONObject();
                aItem.put("label", "Audio " + (isM4a ? "M4A" : "WebM") + " " + Math.max(64, br / 1000) + "k");
                aItem.put("resolution", "Audio Only"); aItem.put("height", -1); aItem.put("fps", 0);
                aItem.put("bitrateKbps", br / 1000); aItem.put("type", isM4a ? "M4A" : "Audio");
                aItem.put("url", u); aItem.put("audioUrl", ""); aItem.put("isLive", isLive);
                aItem.put("ipLocked", true); aItem.put("originalUrl", rawUrl);
                audioOnlyItems.add(aItem);
            }
        }
        JSONArray formats = sd.optJSONArray("formats");
        if (formats != null) {
            for (int i = 0; i < formats.length(); i++) {
                JSONObject f = formats.getJSONObject(i);
                String u = f.optString("url", ""); if (u.isEmpty()) continue;
                int w = f.optInt("width", 0), h = f.optInt("height", 0), fps = f.optInt("fps", 30);
                String key = "mp4_" + h + "_" + fps;
                if (!seenKeys.add(key)) continue;
                JSONObject item = new JSONObject();
                item.put("label", f.optString("qualityLabel", h > 0 ? (h + "p") : "Video") + " (MP4 Muxed)");
                item.put("resolution", w > 0 && h > 0 ? (w + "x" + h) : (h + "p"));
                item.put("height", h); item.put("fps", fps); item.put("bitrateKbps", f.optInt("bitrate", 0) / 1000);
                item.put("type", "MP4"); item.put("url", u); item.put("audioUrl", "");
                item.put("isLive", isLive); item.put("ipLocked", true); item.put("originalUrl", rawUrl); item.put("userAgent", usedUa);
                items.add(item);
            }
        }
        if (adaptive != null) {
            for (int i = 0; i < adaptive.length(); i++) {
                JSONObject f = adaptive.getJSONObject(i);
                String u = f.optString("url", ""), mime = f.optString("mimeType", "");
                if (u.isEmpty() || !mime.startsWith("video/")) continue;
                int w = f.optInt("width", 0), h = f.optInt("height", 0), fps = f.optInt("fps", 30);
                String codecTag = mime.contains("avc1") ? "H.264" : (mime.contains("vp9") ? "VP9" : (mime.contains("av01") ? "AV1" : "Video"));
                if (!seenKeys.add("adap_" + h + "_" + fps + "_" + codecTag)) continue;
                JSONObject item = new JSONObject();
                item.put("label", f.optString("qualityLabel", h + "p") + " (" + codecTag + (bestAudioUrl.isEmpty() ? "" : "+Audio") + ")");
                item.put("resolution", w > 0 && h > 0 ? (w + "x" + h) : (h + "p"));
                item.put("height", h); item.put("fps", fps); item.put("bitrateKbps", f.optInt("bitrate", 0) / 1000);
                item.put("type", codecTag); item.put("url", u); item.put("audioUrl", bestAudioUrl);
                item.put("isLive", isLive); item.put("ipLocked", true); item.put("originalUrl", rawUrl);
                items.add(item);
            }
        }
        Collections.sort(items, (a, b) -> {
            int dh = Integer.compare(b.optInt("height", 0), a.optInt("height", 0));
            return dh != 0 ? dh : Integer.compare(b.optInt("bitrateKbps", 0), a.optInt("bitrateKbps", 0));
        });
        Collections.sort(audioOnlyItems, (a, b) -> Integer.compare(b.optInt("bitrateKbps", 0), a.optInt("bitrateKbps", 0)));
        for (int i = 0; i < Math.min(2, audioOnlyItems.size()); i++) items.add(audioOnlyItems.get(i));
        JSONArray arr = new JSONArray();
        for (JSONObject it : items) arr.put(it);
        out.put("ok", arr.length() > 0); out.put("title", title); out.put("isLive", isLive); out.put("engine", usedClient); out.put("streams", arr);
        if (arr.length() == 0) { out.put("needsSniffer", true); out.put("error", "Stream tidak memiliki URL langsung. Coba lewat Web Sniffer."); }
        return out;
    }

    private String extractYouTubeId(String url) {
        Matcher m = Pattern.compile("(?:v=|/live/|/shorts/|youtu\\.be/|/embed/)([A-Za-z0-9_-]{11})").matcher(url);
        return m.find() ? m.group(1) : null;
    }

    private boolean hasDirectFormatUrl(JSONObject sd) {
        for (String k : new String[]{"formats", "adaptiveFormats"}) {
            JSONArray a = sd.optJSONArray(k);
            if (a != null) {
                for (int i = 0; i < a.length(); i++) {
                    JSONObject fo = a.optJSONObject(i);
                    if (fo != null && !fo.optString("url", "").isEmpty()) return true;
                }
            }
        }
        return false;
    }

    private JSONObject extractTikTok(String rawUrl) throws Exception {
        JSONObject out = new JSONObject();
        out.put("platform", "TikTok"); out.put("originalUrl", rawUrl); out.put("ipLocked", false);
        Map<String, String> h = new HashMap<>();
        h.put("User-Agent", DESKTOP_UA); h.put("Referer", "https://www.tiktok.com/");
        HttpResp pageResp = doHttp("GET", rawUrl, h, null);
        String finalUrl = pageResp.finalUrl != null ? pageResp.finalUrl : rawUrl;
        String html = pageResp.text != null ? pageResp.text : "";
        List<JSONObject> items = new ArrayList<>();
        String title = "TikTok Stream";
        boolean isLive = finalUrl.toLowerCase(Locale.ROOT).contains("/live");
        Matcher um = Pattern.compile("tiktok\\.com/@([A-Za-z0-9._-]+)").matcher(finalUrl);
        String username = um.find() ? um.group(1) : "";
        if (!username.isEmpty() && (isLive || !finalUrl.contains("/video/"))) {
            try {
                HttpResp ar = doHttp("GET", "https://www.tiktok.com/api-live/user/room/?aid=1988&sourceType=54&uniqueId=" + URLEncoder.encode(username, "UTF-8"), h, null);
                if (ar.code == 200 && ar.text != null && ar.text.contains("stream_data")) {
                    JSONObject lr = new JSONObject(ar.text).optJSONObject("data").optJSONObject("liveRoom");
                    if (lr != null) {
                        title = lr.optString("title", "@" + username + " LIVE"); isLive = true;
                        parseTikTokStreamDataNode(lr.optJSONObject("streamData"), items, rawUrl);
                        if (items.isEmpty()) parseTikTokStreamDataNode(lr.optJSONObject("hevcStreamData"), items, rawUrl);
                    }
                }
            } catch (Exception ignored) {}
        }
        if (items.isEmpty() && !html.isEmpty()) {
            Matcher sm = Pattern.compile("\"stream_data\"\\s*:\\s*\"((?:\\\\.|[^\"])*)\"").matcher(html);
            if (sm.find()) {
                try {
                    parseTikTokStreamDataJson(new JSONObject("{\"s\":\"" + sm.group(1) + "\"}").getString("s"), items, rawUrl);
                    isLive = true;
                } catch (Exception ignored) {}
            }
        }
        JSONArray arr = new JSONArray(); for (JSONObject it : items) arr.put(it);
        out.put("ok", arr.length() > 0); out.put("title", title); out.put("isLive", isLive); out.put("streams", arr);
        if (arr.length() == 0) { out.put("needsSniffer", true); out.put("error", "TikTok offline atau dibatasi captcha. Coba lewat Web Sniffer."); }
        return out;
    }

    private void parseTikTokStreamDataNode(JSONObject node, List<JSONObject> items, String rawUrl) {
        if (node == null) return;
        JSONObject pull = node.optJSONObject("pull_data");
        if (pull != null && !pull.optString("stream_data", "").isEmpty()) parseTikTokStreamDataJson(pull.optString("stream_data"), items, rawUrl);
    }

    private void parseTikTokStreamDataJson(String jsonStr, List<JSONObject> items, String rawUrl) {
        try {
            JSONObject data = new JSONObject(jsonStr).optJSONObject("data");
            if (data == null) return;
            String[][] order = {{"origin", "Original", "1080"}, {"full_hd1", "1080p", "1080"}, {"hd1", "720p", "720"}, {"sd2", "540p", "540"}, {"sd1", "480p", "480"}, {"ld", "360p", "360"}};
            Set<String> seen = new HashSet<>();
            for (String[] q : order) {
                JSONObject main = data.optJSONObject(q[0]) != null ? data.optJSONObject(q[0]).optJSONObject("main") : null;
                if (main == null) continue;
                int ht = Integer.parseInt(q[2]);
                for (String[] t : new String[][]{{"hls", "HLS"}, {"flv", "FLV"}}) {
                    String u = main.optString(t[0], "");
                    if (!u.isEmpty() && seen.add(u)) {
                        JSONObject it = new JSONObject();
                        it.put("label", q[1] + " (" + t[1] + ")"); it.put("resolution", q[2] + "p"); it.put("height", ht);
                        it.put("type", t[1]); it.put("url", u); it.put("audioUrl", "");
                        it.put("referer", "https://www.tiktok.com/"); it.put("userAgent", DESKTOP_UA);
                        it.put("isLive", true); it.put("ipLocked", false); it.put("originalUrl", rawUrl);
                        items.add(it);
                    }
                }
            }
        } catch (Exception ignored) {}
    }

    private JSONObject extractKick(String rawUrl) throws Exception {
        JSONObject out = new JSONObject();
        out.put("platform", "Kick"); out.put("originalUrl", rawUrl); out.put("ipLocked", false);
        Map<String, String> h = new HashMap<>();
        h.put("User-Agent", DESKTOP_UA); h.put("Accept", "application/json, text/plain, */*"); h.put("Referer", "https://kick.com/");
        Matcher cm = Pattern.compile("kick\\.com/([A-Za-z0-9_-]+)").matcher(rawUrl);
        if (!cm.find()) { out.put("ok", false); out.put("needsSniffer", true); out.put("error", "Channel Kick tidak ditemukan."); return out; }
        String slug = cm.group(1);
        for (String ep : new String[]{"https://kick.com/api/v2/channels/" + slug, "https://kick.com/api/v2/channels/" + slug + "/livestream"}) {
            HttpResp r = doHttp("GET", ep, h, null);
            if (r.code == 200 && r.text != null && r.text.trim().startsWith("{")) {
                JSONObject j = new JSONObject(r.text);
                String pb = j.optString("playback_url", "");
                if (pb.isEmpty() && j.optJSONObject("data") != null) pb = j.optJSONObject("data").optString("playback_url", "");
                if (!pb.isEmpty()) {
                    JSONObject res = extractHlsDirect(pb, h, "Kick", rawUrl, false);
                    res.put("title", "Kick: " + slug); res.put("isLive", true);
                    return res;
                }
            }
        }
        out.put("ok", false); out.put("needsSniffer", true);
        out.put("error", "Kick diproteksi Cloudflare atau offline. Buka lewat Web Sniffer di bawah.");
        return out;
    }

    private JSONObject extractTwitch(String rawUrl) throws Exception {
        JSONObject out = new JSONObject();
        out.put("platform", "Twitch"); out.put("originalUrl", rawUrl); out.put("ipLocked", false);
        Matcher cm = Pattern.compile("twitch\\.tv/([A-Za-z0-9_]+)").matcher(rawUrl);
        if (!cm.find()) { out.put("ok", false); out.put("needsSniffer", true); out.put("error", "Channel Twitch tidak ditemukan."); return out; }
        String channel = cm.group(1).toLowerCase(Locale.ROOT);
        JSONObject gql = new JSONObject();
        gql.put("operationName", "PlaybackAccessToken_Template");
        gql.put("query", "query PlaybackAccessToken_Template($login: String!, $isLive: Boolean!, $vodID: ID!, $isVod: Boolean!, $playerType: String!) { streamPlaybackAccessToken(channelName: $login, params: {platform: \"web\", playerBackend: \"mediaplayer\", playerType: $playerType}) @include(if: $isLive) { value signature } }");
        gql.put("variables", new JSONObject().put("isLive", true).put("login", channel).put("isVod", false).put("vodID", "").put("playerType", "site"));
        Map<String, String> h = new HashMap<>();
        h.put("Client-ID", "kimne78kx3ncx6brgo4mv6wki5h1ko"); h.put("Content-Type", "application/json"); h.put("User-Agent", DESKTOP_UA);
        HttpResp r = doHttp("POST", "https://gql.twitch.tv/gql", h, gql.toString());
        if (r.code == 200 && r.text != null) {
            JSONObject data = new JSONObject(r.text).optJSONObject("data");
            JSONObject tok = data != null ? data.optJSONObject("streamPlaybackAccessToken") : null;
            if (tok != null && !tok.optString("signature", "").isEmpty()) {
                String m3u8 = "https://usher.ttvnw.net/api/channel/hls/" + channel + ".m3u8?allow_source=true&fast_bread=true&p="
                        + (100000 + secureRandom.nextInt(899999)) + "&player_backend=mediaplayer&playlist_include_framerate=true&sig="
                        + URLEncoder.encode(tok.getString("signature"), "UTF-8") + "&token=" + URLEncoder.encode(tok.getString("value"), "UTF-8");
                JSONObject res = extractHlsDirect(m3u8, null, "Twitch", rawUrl, false);
                res.put("title", "Twitch: " + channel);
                return res;
            }
        }
        out.put("ok", false); out.put("needsSniffer", true);
        out.put("error", "Channel Twitch offline atau gagal mengambil token.");
        return out;
    }

    private JSONObject extractHlsDirect(String m3u8Url, Map<String, String> extraHeaders, String platform, String originalUrl, boolean ipLocked) throws Exception {
        JSONObject out = new JSONObject();
        out.put("platform", platform); out.put("originalUrl", originalUrl); out.put("ipLocked", ipLocked);
        Map<String, String> h = new HashMap<>(); h.put("User-Agent", DESKTOP_UA);
        if (extraHeaders != null) h.putAll(extraHeaders);
        HttpResp r = doHttp("GET", m3u8Url, h, null);
        if (r.code < 200 || r.code >= 300 || r.text == null || !r.text.contains("#EXTM3U")) {
            out.put("ok", false); out.put("error", "Gagal memuat playlist HLS (HTTP " + r.code + ")."); return out;
        }
        String text = r.text;
        String baseUrl = r.finalUrl != null ? r.finalUrl : m3u8Url;
        String[] lines = text.split("\\r?\\n");
        Map<String, String> audioGroups = new HashMap<>();
        for (String line : lines) {
            if (line.startsWith("#EXT-X-MEDIA:") && line.contains("TYPE=AUDIO")) {
                String gid = extractAttr(line, "GROUP-ID"), auri = extractAttr(line, "URI");
                if (gid != null && auri != null && !auri.isEmpty()) {
                    String fullA = new URL(new URL(baseUrl), auri).toString();
                    if (!audioGroups.containsKey(gid) || line.contains("DEFAULT=YES")) audioGroups.put(gid, fullA);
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
                    if (!cand.isEmpty() && !cand.startsWith("#")) { next = cand; break; }
                }
                if (next.isEmpty()) continue;
                String fullUrl = new URL(new URL(baseUrl), next).toString();
                String resStr = extractAttrRaw(line, "RESOLUTION"), bwStr = extractAttrRaw(line, "BANDWIDTH"), fpsStr = extractAttrRaw(line, "FRAME-RATE"), audGrp = extractAttr(line, "AUDIO");
                int w = 0, ht = 0, bwKbps = 0, fps = 0;
                if (resStr != null && resStr.contains("x")) {
                    String[] p = resStr.split("x");
                    try { w = Integer.parseInt(p[0].trim()); ht = Integer.parseInt(p[1].trim()); } catch (Exception ignored) {}
                }
                if (bwStr != null) try { bwKbps = Integer.parseInt(bwStr.trim()) / 1000; } catch (Exception ignored) {}
                if (fpsStr != null) try { fps = Math.round(Float.parseFloat(fpsStr.trim())); } catch (Exception ignored) {}
                String lbl = ht > 0 ? (ht + "p" + (fps >= 48 ? fps : "")) : (bwKbps > 0 ? (bwKbps + " kbps") : "HLS Varian");
                if (bwKbps > 0) lbl += " (" + bwKbps + "k)";
                JSONObject it = new JSONObject();
                it.put("label", lbl); it.put("resolution", (w > 0 && ht > 0) ? (w + "x" + ht) : lbl);
                it.put("height", ht); it.put("fps", fps); it.put("bitrateKbps", bwKbps);
                it.put("type", "HLS .m3u8"); it.put("url", fullUrl);
                it.put("audioUrl", (audGrp != null && audioGroups.containsKey(audGrp)) ? audioGroups.get(audGrp) : "");
                it.put("isLive", true); it.put("ipLocked", ipLocked); it.put("originalUrl", originalUrl);
                variants.add(it);
            }
        }
        boolean isLive = !text.contains("#EXT-X-ENDLIST");
        if (!variants.isEmpty()) {
            try {
                HttpResp vr = doHttp("GET", variants.get(0).getString("url"), h, null);
                if (vr.code == 200 && vr.text != null) isLive = !vr.text.contains("#EXT-X-ENDLIST");
            } catch (Exception ignored) {}
            for (JSONObject v : variants) v.put("isLive", isLive);
            Collections.sort(variants, (a, b) -> {
                int dh = Integer.compare(b.optInt("height", 0), a.optInt("height", 0));
                return dh != 0 ? dh : Integer.compare(b.optInt("bitrateKbps", 0), a.optInt("bitrateKbps", 0));
            });
            JSONObject master = new JSONObject();
            master.put("label", "Master Playlist (Otomatis)"); master.put("resolution", "Adaptif");
            master.put("height", 0); master.put("fps", 0); master.put("bitrateKbps", 0);
            master.put("type", "HLS Master"); master.put("url", baseUrl); master.put("audioUrl", "");
            master.put("isLive", isLive); master.put("ipLocked", ipLocked); master.put("originalUrl", originalUrl);
            variants.add(master);
        } else {
            JSONObject single = new JSONObject();
            single.put("label", isLive ? "HLS Live Stream" : "HLS Video (VOD)"); single.put("resolution", "Asli");
            single.put("height", 0); single.put("type", "HLS .m3u8"); single.put("url", baseUrl);
            single.put("audioUrl", ""); single.put("isLive", isLive); single.put("ipLocked", ipLocked); single.put("originalUrl", originalUrl);
            variants.add(single);
        }
        JSONArray arr = new JSONArray(); for (JSONObject v : variants) arr.put(v);
        out.put("ok", true); out.put("title", platform + (isLive ? " (LIVE)" : " (VOD)")); out.put("isLive", isLive); out.put("streams", arr);
        return out;
    }

    private JSONObject extractDashDirect(String mpdUrl, Map<String, String> extraHeaders) throws Exception {
        JSONObject out = new JSONObject();
        out.put("platform", "MPEG-DASH"); out.put("originalUrl", mpdUrl); out.put("ipLocked", false);
        Map<String, String> h = buildProbeHeaders(mpdUrl, null);
        if (extraHeaders != null) h.putAll(extraHeaders);
        HttpResp r = doHttp("GET", mpdUrl, h, null);
        if (r.code < 200 || r.code >= 300 || r.text == null) {
            out.put("ok", false);
            out.put("error", "Gagal memuat manifest DASH (HTTP " + r.code + ").");
            return out;
        }
        String xml = r.text;
        String finalMpd = r.finalUrl != null ? r.finalUrl : mpdUrl;
        boolean isLive = xml.toLowerCase(Locale.ROOT).contains("type=\"dynamic\"");
        boolean hasDrm = xml.toLowerCase(Locale.ROOT).contains("contentprotection") && (xml.toLowerCase(Locale.ROOT).contains("widevine") || xml.toLowerCase(Locale.ROOT).contains("cenc"));

        List<JSONObject> reps = new ArrayList<>();
        Set<Integer> seenH = new HashSet<>();
        Matcher rm = Pattern.compile("<Representation([^>]+)>").matcher(xml);
        while (rm.find()) {
            String attrs = rm.group(1);
            String hS = extractAttr(attrs, "height");
            String wS = extractAttr(attrs, "width");
            String bwS = extractAttr(attrs, "bandwidth");
            if (hS == null) continue;
            int ht = 0, wd = 0, bwK = 0;
            try { ht = Integer.parseInt(hS); } catch (Exception ignored) {}
            try { if (wS != null) wd = Integer.parseInt(wS); } catch (Exception ignored) {}
            try { if (bwS != null) bwK = Integer.parseInt(bwS) / 1000; } catch (Exception ignored) {}
            if (ht > 0 && seenH.add(ht)) {
                JSONObject it = new JSONObject();
                it.put("label", ht + "p" + (bwK > 0 ? (" (" + bwK + "k)") : "") + " — DASH");
                it.put("resolution", wd > 0 ? (wd + "x" + ht) : (ht + "p"));
                it.put("height", ht);
                it.put("fps", 0);
                it.put("bitrateKbps", bwK);
                it.put("type", "DASH .mpd");
                it.put("url", finalMpd);
                it.put("audioUrl", "");
                it.put("isLive", isLive);
                it.put("ipLocked", false);
                it.put("originalUrl", mpdUrl);
                if (h.containsKey("Referer")) it.put("referer", h.get("Referer"));
                reps.add(it);
            }
        }
        Collections.sort(reps, (a, b) -> Integer.compare(b.optInt("height", 0), a.optInt("height", 0)));
        JSONArray arr = new JSONArray();
        for (JSONObject it : reps) arr.put(it);
        JSONObject mainItem = new JSONObject();
        mainItem.put("label", "Auto / Tertinggi (DASH " + (isLive ? "LIVE" : "VOD") + ")");
        mainItem.put("resolution", "Auto");
        mainItem.put("height", 0); mainItem.put("fps", 0);
        mainItem.put("type", "DASH .mpd"); mainItem.put("url", finalMpd);
        mainItem.put("audioUrl", ""); mainItem.put("isLive", isLive); mainItem.put("ipLocked", false); mainItem.put("originalUrl", mpdUrl);
        if (h.containsKey("Referer")) mainItem.put("referer", h.get("Referer"));
        arr.put(mainItem);

        out.put("ok", true);
        out.put("title", "MPEG-DASH " + (isLive ? "LIVE" : "VOD") + (hasDrm ? " [DRM]" : ""));
        out.put("isLive", isLive);
        out.put("hasDrm", hasDrm);
        out.put("streams", arr);
        return out;
    }

    private JSONObject extractGenericPage(String rawUrl) throws Exception {
        JSONObject out = new JSONObject();
        out.put("platform", "Web"); out.put("originalUrl", rawUrl); out.put("ipLocked", false);
        Map<String, String> h = new HashMap<>(); h.put("User-Agent", DESKTOP_UA);
        HttpResp r = doHttp("GET", rawUrl, h, null);
        String body = r.text != null ? r.text : "";
        if (body.trim().startsWith("#EXTM3U") || (r.contentType != null && r.contentType.contains("mpegurl"))) {
            return extractHlsDirect(rawUrl, h, "HLS Proxy", rawUrl, false);
        }
        if (body.contains("<MPD") || (r.contentType != null && r.contentType.contains("dash+xml"))) {
            return extractDashDirect(rawUrl, h);
        }
        if (r.contentType != null && (r.contentType.startsWith("video/") || r.contentType.startsWith("audio/") || r.contentType.startsWith("image/"))) {
            JSONArray arr = new JSONArray();
            JSONObject it = new JSONObject();
            it.put("label", "Media Langsung (" + r.contentType + ")"); it.put("resolution", "Asli"); it.put("height", 0);
            it.put("type", "Direct"); it.put("url", r.finalUrl != null ? r.finalUrl : rawUrl); it.put("audioUrl", "");
            it.put("isLive", false); it.put("ipLocked", false); it.put("originalUrl", rawUrl);
            arr.put(it);
            out.put("ok", true); out.put("title", "Media Langsung"); out.put("isLive", false); out.put("streams", arr);
            return out;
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
            it.put("label", "Media Web Terdeteksi"); it.put("resolution", "Asli"); it.put("height", 0);
            it.put("type", u.contains(".mpd") ? "DASH" : (u.contains(".flv") ? "FLV" : "MP4"));
            it.put("url", u); it.put("audioUrl", ""); it.put("referer", rawUrl);
            it.put("isLive", u.contains(".m3u8") || u.contains(".flv")); it.put("ipLocked", false); it.put("originalUrl", rawUrl);
            arr.put(it);
        }
        if (arr.length() > 0) { out.put("ok", true); out.put("title", "Link Media Situs"); out.put("isLive", false); out.put("streams", arr); return out; }
        out.put("ok", false); out.put("needsSniffer", true);
        out.put("error", "Situs memuat video via JavaScript. Tekan Web Sniffer di bawah, putar video, lalu tekan Scan/Selesai.");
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
        int idx = text.indexOf(marker); if (idx < 0) return null;
        int brace = text.indexOf('{', idx); if (brace < 0) return null;
        int depth = 0; boolean inStr = false, esc = false;
        for (int i = brace; i < text.length(); i++) {
            char c = text.charAt(i);
            if (inStr) { if (esc) esc = false; else if (c == '\\') esc = true; else if (c == '"') inStr = false; }
            else { if (c == '"') inStr = true; else if (c == '{') depth++; else if (c == '}' && --depth == 0) return text.substring(brace, i + 1); }
        }
        return null;
    }

    @JavascriptInterface
    public String sealGitHubSecret(String secretValue, String base64PublicKey) {
        try { return SealedBox.sealForGitHub(secretValue, base64PublicKey, secureRandom); }
        catch (Exception e) { return "ERR:" + e.getMessage(); }
    }

    @JavascriptInterface
    public String readAssetBase64(String assetPath) {
        try (InputStream is = activity.getAssets().open(assetPath)) {
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            byte[] buf = new byte[8192]; int n;
            while ((n = is.read(buf)) != -1) baos.write(buf, 0, n);
            return Base64.encodeToString(baos.toByteArray(), Base64.NO_WRAP);
        } catch (Exception e) { return "ERR:" + e.getMessage(); }
    }

    @JavascriptInterface
    public String randomSecretHex(int numBytes) {
        int len = Math.max(12, Math.min(32, numBytes));
        byte[] b = new byte[len]; secureRandom.nextBytes(b);
        StringBuilder sb = new StringBuilder(len * 2);
        for (byte x : b) sb.append(String.format(Locale.US, "%02x", x & 0xFF));
        return sb.toString();
    }

    @JavascriptInterface
    public void openExternalUrl(final String url) {
        activity.runOnUiThread(() -> {
            try { activity.startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url))); } catch (Exception ignored) {}
        });
    }

    @JavascriptInterface
    public void openSniffer(final String url) { activity.runOnUiThread(() -> activity.openSnifferOverlay(url)); }

    @JavascriptInterface
    public void clearSniffer() { activity.clearSniffedItems(); }

    @JavascriptInterface
    public String getSniffedLinks() { return activity.getSniffedItemsJson(); }

    private String normalizeCloudUrl(String u) {
        if (u == null) return "";
        String s = u.trim();
        if (s.contains("github.com/") && s.contains("/blob/")) {
            return s.replace("https://github.com/", "https://raw.githubusercontent.com/").replace("/blob/", "/");
        }
        Matcher gd = Pattern.compile("drive\\.google\\.com/file/d/([A-Za-z0-9_-]+)").matcher(s);
        if (gd.find()) {
            return "https://drive.google.com/uc?export=download&id=" + gd.group(1);
        }
        if (s.contains("dropbox.com") && s.contains("dl=0")) return s.replace("dl=0", "dl=1");
        return s;
    }
}
