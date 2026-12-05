#!/usr/bin/env python3
"""
HasStudio v4.9 — Watchdog Engine (GitHub Actions Runner)
- 100% kompatibel dengan perilaku bawaan v4.8 (Streamlink HLS piping, Header Auto whitelist ketat,
  6 platform Cookie Secrets, Multi-Video PiP, Audio BG universal, Image/Text Cloud overlay,
  Mode COPY/ENCODE, Multi-RTMP, Hot-Swap Ganti Sumber Live, AES-256-GCM Gist).
- Tambahan v4.9: Dukungan opt-in resep hasil 'Tes Server' (aktif HANYA jika probeApplied=True).
"""

import base64
import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path

import requests
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAX_JOB_SECONDS = int(os.environ.get("MAX_JOB_SECONDS", "21000"))  # 5 jam 50 menit
POLL_INTERVAL = 6
UA_CHROME = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
FONT_PATH = "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"

# Whitelist ketat CDN yang memang wajib Referer/Origin pada mode Header: Auto (Aman)
STRICT_HEADER_WHITELIST = [
    ("pstatic.net", "https://chzzk.naver.com/", "https://chzzk.naver.com"),
    ("chzzk.naver.com", "https://chzzk.naver.com/", "https://chzzk.naver.com"),
    ("bilivideo", "https://live.bilibili.com/", "https://live.bilibili.com"),
    ("bilibili.com", "https://live.bilibili.com/", "https://live.bilibili.com"),
    ("vidio.com", "https://www.vidio.com/", "https://www.vidio.com"),
    ("vidio-com", "https://www.vidio.com/", "https://www.vidio.com"),
]

# Fallback header jika akses polos gagal
FALLBACK_HEADERS = [
    ("kick.com", "https://kick.com/", "https://kick.com"),
    ("live-video.net", "https://kick.com/", "https://kick.com"),
    ("tiktok.com", "https://www.tiktok.com/", "https://www.tiktok.com"),
    ("tiktokcdn", "https://www.tiktok.com/", "https://www.tiktok.com"),
    ("x.com", "https://x.com/", "https://x.com"),
    ("twitter.com", "https://x.com/", "https://x.com"),
    ("instagram.com", "https://www.instagram.com/", "https://www.instagram.com"),
    ("facebook.com", "https://www.facebook.com/", "https://www.facebook.com"),
]

COOKIE_MAP = [
    (("youtube.com", "youtu.be", "googlevideo.com"), "YT_COOKIES"),
    (("tiktok.com", "tiktokcdn"), "COOKIE_TIKTOK"),
    (("x.com", "twitter.com", "twimg.com"), "COOKIE_X"),
    (("kick.com",), "COOKIE_KICK"),
    (("instagram.com", "cdninstagram.com"), "COOKIE_IG"),
    (("chzzk.naver.com", "naver.com", "pstatic.net"), "COOKIE_CHZZK"),
]


def log(msg: str):
    ts = time.strftime("%H:%M:%S")
    print(f"[{ts}] {msg}", flush=True)


def mask_url(url: str) -> str:
    if not url:
        return ""
    try:
        p = urllib.parse.urlsplit(url)
        host = p.netloc or ""
        path = p.path or ""
        if len(path) > 36:
            path = path[:24] + "..." + path[-8:]
        q = "?<redacted>" if p.query else ""
        return f"{p.scheme}://{host}{path}{q}"
    except Exception:
        return url[:28] + "..."


def decrypt_aes_gcm(b64_data: str, passphrase: str) -> dict:
    raw = base64.b64decode(b64_data.strip())
    if len(raw) < 1 + 16 + 12 + 16:
        raise ValueError("Payload terenkripsi terlalu pendek")
    ver = raw[0]
    if ver != 1:
        raise ValueError(f"Versi enkripsi tidak didukung: {ver}")
    salt = raw[1:17]
    iv = raw[17:29]
    ct = raw[29:]
    key = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, 100000, dklen=32)
    pt = AESGCM(key).decrypt(iv, ct, None)
    return json.loads(pt.decode("utf-8"))


def encrypt_aes_gcm(obj: dict, passphrase: str) -> str:
    pt = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    salt = os.urandom(16)
    iv = os.urandom(12)
    key = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, 100000, dklen=32)
    ct = AESGCM(key).encrypt(iv, pt, None)
    return base64.b64encode(b"\x01" + salt + iv + ct).decode("ascii")


def gist_headers(token: str) -> dict:
    return {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }


def fetch_gist_files(gist_id: str, token: str) -> dict:
    r = requests.get(f"https://api.github.com/gists/{gist_id}", headers=gist_headers(token), timeout=15)
    r.raise_for_status()
    return r.json().get("files", {})


def patch_gist_files(gist_id: str, token: str, files: dict):
    try:
        requests.patch(
            f"https://api.github.com/gists/{gist_id}",
            headers=gist_headers(token),
            json={"files": files},
            timeout=15,
        )
    except Exception as e:
        log(f"[Gist] Gagal update status: {str(e)[:80]}")


def get_cookie_file(url: str) -> str:
    low = (url or "").lower()
    env_name = None
    for domains, ename in COOKIE_MAP:
        if any(d in low for d in domains):
            env_name = ename
            break
    if not env_name:
        return ""
    raw = (os.environ.get(env_name) or "").strip()
    if not raw:
        return ""
    if not raw.startswith("# Netscape"):
        raw = "# Netscape HTTP Cookie File\n" + raw
    ck_path = f"/tmp/ck_{env_name.lower()}.txt"
    with open(ck_path, "w", encoding="utf-8") as f:
        f.write(raw + "\n")
    return ck_path


def get_auto_headers(url: str, header_mode: str = "auto", custom_headers: dict = None, allow_fallback: bool = False) -> dict:
    mode = (header_mode or "auto").lower()
    if mode in ("off", "polos", "none"):
        return {}
    if mode == "custom" and custom_headers:
        return {k: v for k, v in custom_headers.items() if v}
    low = (url or "").lower()
    for pat, ref, orig in STRICT_HEADER_WHITELIST:
        if pat in low:
            return {"Referer": ref, "Origin": orig, "User-Agent": UA_CHROME}
    if allow_fallback:
        for pat, ref, orig in FALLBACK_HEADERS:
            if pat in low:
                return {"Referer": ref, "Origin": orig, "User-Agent": UA_CHROME}
    return {}


def normalize_direct_cloud_url(url: str) -> str:
    u = (url or "").strip()
    if not u:
        return ""
    # GitHub blob -> raw
    m = re.match(r"https?://github\.com/([^/]+)/([^/]+)/blob/(.+)", u)
    if m:
        return f"https://raw.githubusercontent.com/{m.group(1)}/{m.group(2)}/{m.group(3)}"
    # Google Drive share link -> direct download
    m = re.search(r"drive\.google\.com/file/d/([a-zA-Z0-9_-]+)", u)
    if m:
        return f"https://drive.google.com/uc?export=download&id={m.group(1)}"
    # Dropbox -> dl=1
    if "dropbox.com" in u:
        if "dl=0" in u:
            return u.replace("dl=0", "dl=1")
        if "dl=1" not in u:
            sep = "&" if "?" in u else "?"
            return u + sep + "dl=1"
    return u


def is_direct_media_url(url: str) -> bool:
    low = (url or "").lower().split("?")[0]
    return low.endswith((".m3u8", ".mpd", ".mp4", ".mkv", ".flv", ".ts", ".mp3", ".aac", ".m4a", ".ogg", ".wav"))


def is_hls_url(url: str) -> bool:
    low = (url or "").lower()
    return ".m3u8" in low or "playlist.m3u8" in low or "/hls/" in low


def build_ytdlp_format(quality: str, audio_only: bool = False) -> str:
    if audio_only:
        return "bestaudio[ext=m4a]/bestaudio/best"
    q = (quality or "best").lower()
    hmap = {
        "1080p60": 1080,
        "1080p": 1080,
        "720p60": 720,
        "720p": 720,
        "480p": 480,
        "360p": 360,
    }
    if q in hmap:
        h = hmap[q]
        return f"b[height<={h}][protocol*=m3u8]/b[height<={h}]/best[height<={h}]/b[protocol*=m3u8]/b"
    return "b[protocol*=m3u8]/best[ext=mp4]/b"


def resolve_media_url(item: dict, audio_only: bool = False) -> tuple:
    """
    Mengembalikan (resolved_url, headers_dict, engine_hint)
    engine_hint: 'streamlink' atau 'ffmpeg'
    - Jika item punya probeApplied=True dan probeRecipe valid, pakai resep pemenang hasil Tes Server.
    - Jika tidak, jalankan 100% alur bawaan v4.8.
    """
    raw_url = normalize_direct_cloud_url(item.get("url", ""))
    if not raw_url:
        return "", {}, "ffmpeg"

    probe_applied = bool(item.get("probeApplied")) and isinstance(item.get("probeRecipe"), dict)
    if probe_applied:
        rec = item["probeRecipe"]
        log(f"[ProbeRecipe] Memakai resep teruji: engine={rec.get('engine')} extractor={rec.get('extractor')} hdr={rec.get('headerMode')}")
        hdrs = dict(rec.get("headers") or {})
        engine = rec.get("engine") or ("streamlink" if is_hls_url(raw_url) else "ffmpeg")
        ext = rec.get("extractor") or "direct"
        if ext == "direct":
            return raw_url, hdrs, engine
        # Ekstrak via yt-dlp dengan argumen persis resep
        cmd = ["yt-dlp", "--no-warnings", "--no-playlist", "--js-runtimes", "node"]
        if rec.get("useImpersonate"):
            cmd += ["--impersonate", "chrome"]
        if rec.get("ytClient"):
            cmd += ["--extractor-args", f"youtube:player_client={rec['ytClient']}"]
        if rec.get("useCookies"):
            ck = get_cookie_file(raw_url)
            if ck:
                cmd += ["--cookies", ck]
        for k, v in hdrs.items():
            cmd += ["--add-header", f"{k}:{v}"]
        fmt = build_ytdlp_format(item.get("quality", "best"), audio_only=audio_only)
        cmd += ["-f", fmt, "-g", raw_url]
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            out = next((ln.strip() for ln in (p.stdout or "").splitlines() if ln.strip().startswith("http")), "")
            if p.returncode == 0 and out:
                if not hdrs:
                    hdrs = get_auto_headers(out, rec.get("headerMode", "auto"))
                return out, hdrs, engine
            log(f"[ProbeRecipe] Ekstrak resep gagal, fallback ke v4.8: {(p.stderr or '')[:100]}")
        except Exception as e:
            log(f"[ProbeRecipe] Exception, fallback ke v4.8: {str(e)[:80]}")

    # === ALUR BAWAAN v4.8 (100% UTUH) ===
    header_mode = item.get("headerMode", "auto")
    custom_headers = item.get("headers") if isinstance(item.get("headers"), dict) else {}
    hdrs = get_auto_headers(raw_url, header_mode, custom_headers, allow_fallback=False)

    if is_direct_media_url(raw_url):
        engine = "streamlink" if (is_hls_url(raw_url) and not audio_only) else "ffmpeg"
        return raw_url, hdrs, engine

    # Platform page URL -> coba streamlink/yt-dlp
    ck = get_cookie_file(raw_url)
    fmt = build_ytdlp_format(item.get("quality", "best"), audio_only=audio_only)
    low = raw_url.lower()

    attempts = []
    base = ["yt-dlp", "--no-warnings", "--no-playlist", "--js-runtimes", "node"]
    if "youtube.com" in low or "youtu.be" in low:
        c1 = base + ["--extractor-args", "youtube:player_client=web_safari,tv,web"]
        if ck:
            c1 += ["--cookies", ck]
        attempts.append(("yt-hls", c1 + ["-f", fmt, "-g", raw_url]))
        c2 = list(base)
        if ck:
            c2 += ["--cookies", ck]
        attempts.append(("yt-std", c2 + ["-f", fmt, "-g", raw_url]))
    else:
        c1 = list(base)
        if ck:
            c1 += ["--cookies", ck]
        attempts.append(("ytdlp-std", c1 + ["-f", fmt, "-g", raw_url]))
        c2 = base + ["--impersonate", "chrome"]
        if ck:
            c2 += ["--cookies", ck]
        attempts.append(("ytdlp-cffi", c2 + ["-f", fmt, "-g", raw_url]))

    for label, cmd in attempts:
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            out = next((ln.strip() for ln in (p.stdout or "").splitlines() if ln.strip().startswith("http")), "")
            if p.returncode == 0 and out:
                final_hdrs = hdrs or get_auto_headers(out, header_mode, custom_headers, allow_fallback=False)
                eng = "streamlink" if (is_hls_url(out) and not audio_only) else "ffmpeg"
                log(f"[Resolve:{label}] OK -> {mask_url(out)} (engine={eng})")
                return out, final_hdrs, eng
        except Exception as e:
            log(f"[Resolve:{label}] error: {str(e)[:80]}")

    # Fallback langsung ke raw_url
    return raw_url, hdrs, ("streamlink" if is_hls_url(raw_url) else "ffmpeg")


def format_ffmpeg_headers(hdrs: dict) -> str:
    if not hdrs:
        return ""
    return "".join(f"{k}: {v}\r\n" for k, v in hdrs.items() if v)


def download_asset(url: str, dst_path: str, hdrs: dict = None) -> bool:
    u = normalize_direct_cloud_url(url)
    if not u:
        return False
    h = {"User-Agent": UA_CHROME}
    if hdrs:
        h.update(hdrs)
    try:
        r = requests.get(u, headers=h, timeout=20, allow_redirects=True)
        if r.status_code == 200 and r.content:
            with open(dst_path, "wb") as f:
                f.write(r.content)
            return True
    except Exception as e:
        log(f"[Asset] Gagal unduh {mask_url(u)}: {str(e)[:80]}")
    return False


def start_streamlink_pipe(media_url: str, hdrs: dict):
    cmd = [
        "streamlink",
        "--stdout",
        "--loglevel", "warning",
        "--stream-segment-threads", "4",
        "--ringbuffer-size", "32M",
        "--hls-live-restart",
        "--retry-streams", "3",
        "--retry-max", "5",
    ]
    for k, v in (hdrs or {}).items():
        if v:
            cmd += ["--http-header", f"{k}={v}"]
    target = f"hlsvariant://{media_url}" if is_hls_url(media_url) else media_url
    cmd += [target, "best"]
    log(f"[Streamlink] Start pipe -> {mask_url(media_url)}")
    return subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def build_rtmp_outputs(cfg: dict) -> list:
    outs = []
    primary_url = (cfg.get("rtmpUrl") or "").strip().rstrip("/")
    primary_key = (cfg.get("streamKey") or "").strip()
    if primary_url and primary_key:
        outs.append(f"{primary_url}/{primary_key}")
    elif primary_url:
        outs.append(primary_url)
    for ex in (cfg.get("extraRtmp") or []):
        eu = (ex.get("url") or "").strip().rstrip("/")
        ek = (ex.get("key") or "").strip()
        if eu and ek:
            outs.append(f"{eu}/{ek}")
        elif eu:
            outs.append(eu)
    return outs


def kill_proc_tree(proc):
    if not proc:
        return
    try:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
    except Exception:
        pass


class LiveController:
    def __init__(self, gist_id: str, token: str, secret_key: str):
        self.gist_id = gist_id
        self.token = token
        self.secret_key = secret_key
        self.cfg = {}
        self.stop_event = threading.Event()
        self.reload_event = threading.Event()
        self.last_swap_ts = 0
        self.last_cfg_ts = 0
        self.start_time = time.monotonic()
        self.current_sl = None
        self.current_ff = None
        self.status_text = "BOOTING"

    def update_status(self, state: str, detail: str = ""):
        self.status_text = state
        payload = {
            "state": state,
            "detail": detail[:180],
            "uptime_sec": int(time.monotonic() - self.start_time),
            "ts": int(time.time()),
        }
        try:
            enc = encrypt_aes_gcm(payload, self.secret_key)
            patch_gist_files(self.gist_id, self.token, {"status.enc": {"content": enc}})
        except Exception:
            pass

    def poll_loop(self):
        while not self.stop_event.is_set():
            try:
                if time.monotonic() - self.start_time >= MAX_JOB_SECONDS:
                    log("[Watchdog] Mencapai batas waktu aman 5j 50m, menghentikan sesi rapi.")
                    self.stop_event.set()
                    self.kill_active()
                    break

                files = fetch_gist_files(self.gist_id, self.token)
                # Cek sinyal STOP
                if "stop.flag" in files and (files["stop.flag"].get("content") or "").strip() == "STOP":
                    log("[Watchdog] Menerima sinyal STOP dari aplikasi.")
                    self.stop_event.set()
                    self.kill_active()
                    break

                # Cek update config penuh (Terapkan Semua Layer Studio)
                if "config.enc" in files:
                    raw_c = (files["config.enc"].get("content") or "").strip()
                    if raw_c:
                        new_cfg = decrypt_aes_gcm(raw_c, self.secret_key)
                        c_ts = int(new_cfg.get("ts") or 0)
                        if c_ts > self.last_cfg_ts and self.last_cfg_ts > 0:
                            log("[Watchdog] Konfigurasi Studio baru diterima, me-reload pipeline...")
                            self.cfg = new_cfg
                            self.last_cfg_ts = c_ts
                            self.reload_event.set()
                            self.kill_active()

                # Cek Ganti Sumber Live (swap.enc)
                if "swap.enc" in files:
                    raw_s = (files["swap.enc"].get("content") or "").strip()
                    if raw_s and raw_s != "NONE":
                        sw = decrypt_aes_gcm(raw_s, self.secret_key)
                        s_ts = int(sw.get("ts") or 0)
                        if s_ts > self.last_swap_ts:
                            self.last_swap_ts = s_ts
                            log("[Watchdog] Menerima perintah Ganti Sumber Live!")
                            if sw.get("video"):
                                self.cfg["video"] = sw["video"]
                            if sw.get("sepAudio") is not None:
                                self.cfg["sepAudio"] = sw["sepAudio"]
                            self.reload_event.set()
                            self.kill_active()
            except Exception as e:
                log(f"[Poll] Warning: {str(e)[:90]}")

            self.stop_event.wait(POLL_INTERVAL)

    def kill_active(self):
        kill_proc_tree(self.current_ff)
        kill_proc_tree(self.current_sl)

    def run_once(self):
        cfg = self.cfg
        outputs = build_rtmp_outputs(cfg)
        if not outputs:
            log("[Error] Tujuan RTMP kosong.")
            self.update_status("ERROR", "URL RTMP / Stream Key kosong")
            self.stop_event.set()
            return

        main_vid = cfg.get("video") or {}
        media_url, hdrs, engine = resolve_media_url(main_vid, audio_only=False)
        if not media_url:
            log("[Error] URL Video Utama kosong / gagal diekstrak.")
            self.update_status("RETRY", "Menunggu URL video utama...")
            time.sleep(5)
            return

        encode_mode = (cfg.get("encodeMode") or "copy").lower()
        sep_audio = cfg.get("sepAudio") or {}
        bg_audio = cfg.get("bgAudio") or {}
        img_ov = cfg.get("imageOverlay") or {}
        txt_ov = cfg.get("textOverlay") or {}
        extra_vids = [v for v in (cfg.get("extraVideos") or []) if (v.get("url") or "").strip()]
        color_eq = cfg.get("colorEq") or {}

        has_overlay = bool(
            (img_ov.get("enabled") and img_ov.get("url"))
            or (txt_ov.get("enabled") and (txt_ov.get("text") or txt_ov.get("cloudUrl")))
            or extra_vids
            or bg_audio.get("enabled")
            or (sep_audio.get("url") or "").strip()
            or color_eq.get("enabled")
        )
        if has_overlay and encode_mode == "copy":
            encode_mode = "encode"
            log("[Watchdog] Overlay/Audio tambahan aktif -> otomatis pakai Mode ENCODE.")

        is_vod_loop = (main_vid.get("mode") or "live").lower() == "vod"
        use_streamlink = (engine == "streamlink") and (not is_vod_loop)

        sl_proc = None
        ff_cmd = ["ffmpeg", "-hide_banner", "-loglevel", "warning", "-re"]

        # Input 0: Video Utama
        if use_streamlink:
            sl_proc = start_streamlink_pipe(media_url, hdrs)
            self.current_sl = sl_proc
            ff_cmd += ["-fflags", "+genpts+discardcorrupt", "-i", "pipe:0"]
        else:
            if is_vod_loop:
                ff_cmd += ["-stream_loop", "-1"]
            else:
                ff_cmd += ["-reconnect", "1", "-reconnect_streamed", "1", "-reconnect_delay_max", "5"]
            h_str = format_ffmpeg_headers(hdrs)
            if h_str:
                ff_cmd += ["-headers", h_str]
            ff_cmd += ["-fflags", "+genpts+discardcorrupt", "-i", media_url]

        next_in = 1
        sep_audio_idx = None
        bg_audio_idx = None
        img_idx = None
        extra_vid_indices = []

        # Audio Terpisah (pengganti audio video utama)
        if (sep_audio.get("url") or "").strip():
            au_url, au_hdrs, _ = resolve_media_url(sep_audio, audio_only=True)
            if au_url:
                ah = format_ffmpeg_headers(au_hdrs)
                if ah:
                    ff_cmd += ["-headers", ah]
                ff_cmd += ["-reconnect", "1", "-reconnect_streamed", "1", "-i", au_url]
                sep_audio_idx = next_in
                next_in += 1

        # Audio BG Mandiri
        if bg_audio.get("enabled") and (bg_audio.get("url") or "").strip():
            bg_url, bg_hdrs, _ = resolve_media_url(bg_audio, audio_only=True)
            if bg_url:
                if bg_audio.get("loop", True):
                    ff_cmd += ["-stream_loop", "-1"]
                bh = format_ffmpeg_headers(bg_hdrs)
                if bh:
                    ff_cmd += ["-headers", bh]
                ff_cmd += ["-i", bg_url]
                bg_audio_idx = next_in
                next_in += 1

        # Extra Videos (PiP)
        for ev in extra_vids:
            ev_url, ev_hdrs, _ = resolve_media_url(ev, audio_only=False)
            if ev_url:
                if (ev.get("mode") or "live").lower() == "vod":
                    ff_cmd += ["-stream_loop", "-1"]
                eh = format_ffmpeg_headers(ev_hdrs)
                if eh:
                    ff_cmd += ["-headers", eh]
                ff_cmd += ["-i", ev_url]
                extra_vid_indices.append((next_in, ev))
                next_in += 1

        # Image Overlay
        if img_ov.get("enabled") and (img_ov.get("url") or "").strip():
            img_path = "/tmp/ov_logo.png"
            ih = img_ov.get("probeRecipe", {}).get("headers") if img_ov.get("probeApplied") else None
            if download_asset(img_ov["url"], img_path, ih):
                ff_cmd += ["-loop", "1", "-i", img_path]
                img_idx = next_in
                next_in += 1

        # Text Overlay (Manual atau Cloud .txt)
        txt_file_path = None
        if txt_ov.get("enabled"):
            txt_content = (txt_ov.get("text") or "").strip()
            if (txt_ov.get("source") or "manual") == "cloud" and (txt_ov.get("cloudUrl") or "").strip():
                th = txt_ov.get("probeRecipe", {}).get("headers") if txt_ov.get("probeApplied") else None
                tmp_txt = "/tmp/ov_cloud.txt"
                if download_asset(txt_ov["cloudUrl"], tmp_txt, th):
                    txt_file_path = tmp_txt
            elif txt_content:
                tmp_txt = "/tmp/ov_manual.txt"
                with open(tmp_txt, "w", encoding="utf-8") as f:
                    f.write(txt_content)
                txt_file_path = tmp_txt

        # Build filter_complex atau COPY
        if encode_mode == "copy":
            ff_cmd += ["-map", "0:v:0", "-map", "0:a:0?", "-c", "copy"]
        else:
            fc = []
            cur_v = "0:v"

            # Scale target resolution jika dipilih
            res = (cfg.get("resolution") or "source").lower()
            res_map = {"1080p": "1920:1080", "720p": "1280:720", "480p": "854:480"}
            if res in res_map:
                w, h = res_map[res].split(":")
                fc.append(f"[{cur_v}]scale={w}:{h}:force_original_aspect_ratio=decrease,pad={w}:{h}:(ow-iw)/2:(oh-ih)/2[vbase]")
                cur_v = "vbase"

            # Color EQ
            if color_eq.get("enabled"):
                br = float(color_eq.get("brightness", 0))
                ct = float(color_eq.get("contrast", 1))
                st = float(color_eq.get("saturation", 1))
                fc.append(f"[{cur_v}]eq=brightness={br:.2f}:contrast={ct:.2f}:saturation={st:.2f}[veq]")
                cur_v = "veq"

            # PiP Extra Videos
            for idx_pos, (vin, ev) in enumerate(extra_vid_indices):
                pw = int(ev.get("width", 420))
                px = int(ev.get("x", 40))
                py = int(ev.get("y", 40))
                fc.append(f"[{vin}:v]scale={pw}:-2[pip{idx_pos}]")
                nxt = f"vpip{idx_pos}"
                fc.append(f"[{cur_v}][pip{idx_pos}]overlay={px}:{py}:shortest=0[{nxt}]")
                cur_v = nxt

            # Image Overlay
            if img_idx is not None:
                iw = int(img_ov.get("width", 180))
                ix = int(img_ov.get("x", 30))
                iy = int(img_ov.get("y", 30))
                op = max(0.05, min(1.0, float(img_ov.get("opacity", 1.0))))
                fc.append(f"[{img_idx}:v]scale={iw}:-2,format=rgba,colorchannelmixer=aa={op:.2f}[imgov]")
                fc.append(f"[{cur_v}][imgov]overlay={ix}:{iy}[vimg]")
                cur_v = "vimg"

            # Text Overlay
            if txt_file_path and os.path.exists(FONT_PATH):
                fs = int(txt_ov.get("fontSize", 34))
                col = (txt_ov.get("color") or "white").replace("#", "0x")
                ty = int(txt_ov.get("y", 40))
                tx = int(txt_ov.get("x", 40))
                if txt_ov.get("running", False):
                    spd = int(txt_ov.get("speed", 90))
                    x_expr = f"w-mod(t*{spd}\\,w+tw)"
                else:
                    x_expr = str(tx)
                fc.append(
                    f"[{cur_v}]drawtext=fontfile={FONT_PATH}:textfile={txt_file_path}:"
                    f"fontsize={fs}:fontcolor={col}:box=1:boxcolor=black@0.45:boxborderw=8:"
                    f"x={x_expr}:y={ty}[vtxt]"
                )
                cur_v = "vtxt"

            fc.append(f"[{cur_v}]format=yuv420p[vout]")

            # Audio routing
            primary_a = f"{sep_audio_idx}:a" if sep_audio_idx is not None else "0:a"
            if bg_audio_idx is not None:
                vol = float(bg_audio.get("volume", 0.35))
                fc.append(f"[{bg_audio_idx}:a]volume={vol:.2f}[bga]")
                fc.append(f"[{primary_a}][bga]amix=inputs=2:duration=first:dropout_transition=2:normalize=0[aout]")
                a_map = "[aout]"
            else:
                a_map = f"{sep_audio_idx}:a:0" if sep_audio_idx is not None else "0:a:0?"

            ff_cmd += ["-filter_complex", ";".join(fc), "-map", "[vout]", "-map", a_map]

            fps = str(cfg.get("fps") or "source").lower()
            if fps in ("30", "60"):
                ff_cmd += ["-r", fps, "-g", str(int(fps) * 2)]
            else:
                ff_cmd += ["-g", "60"]

            preset = cfg.get("preset") or "superfast"
            vbit = cfg.get("videoBitrate") or "4500k"
            abit = cfg.get("audioBitrate") or "128k"
            ff_cmd += [
                "-c:v", "libx264", "-preset", preset, "-tune", "zerolatency",
                "-b:v", vbit, "-maxrate", vbit, "-bufsize", "9000k",
                "-c:a", "aac", "-b:a", abit, "-ar", "44100",
            ]

        # Output RTMP (Single atau Multi-RTMP Tee)
        if len(outputs) == 1:
            ff_cmd += ["-flvflags", "no_duration_filesize", "-f", "flv", outputs[0]]
        else:
            tee_str = "|".join(f"[f=flv:onfail=ignore]{u}" for u in outputs)
            ff_cmd += ["-flags", "+global_header", "-f", "tee", tee_str]

        log(f"[FFmpeg] Mulai siaran ({encode_mode.upper()}, {len(outputs)} tujuan RTMP)...")
        self.update_status("LIVE", f"Mode {encode_mode.upper()} | Engine {'Streamlink' if use_streamlink else 'FFmpeg'}")

        stdin_pipe = sl_proc.stdout if sl_proc else subprocess.DEVNULL
        ff_proc = subprocess.Popen(ff_cmd, stdin=stdin_pipe, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.current_ff = ff_proc
        if sl_proc and sl_proc.stdout:
            sl_proc.stdout.close()

        for line in ff_proc.stdout:
            ln = line.strip()
            if ln and not ln.startswith("frame="):
                # Sensor stream key jika muncul di log error
                safe_ln = re.sub(r"(rtmps?://[^/\s]+/[^/\s]+/)([^\s'\"]+)", r"\1<STREAM_KEY>", ln)
                log(f"[FFmpeg] {safe_ln[:180]}")

        rc = ff_proc.wait()
        kill_proc_tree(sl_proc)
        self.current_ff = None
        self.current_sl = None
        log(f"[Watchdog] FFmpeg selesai dengan kode {rc}.")

    def start(self):
        files = fetch_gist_files(self.gist_id, self.token)
        if "config.enc" not in files:
            raise RuntimeError("config.enc tidak ditemukan di Gist")
        self.cfg = decrypt_aes_gcm(files["config.enc"]["content"], self.secret_key)
        self.last_cfg_ts = int(self.cfg.get("ts") or 1)

        poller = threading.Thread(target=self.poll_loop, daemon=True)
        poller.start()

        while not self.stop_event.is_set():
            self.reload_event.clear()
            self.run_once()
            if self.stop_event.is_set():
                break
            if self.reload_event.is_set():
                log("[Watchdog] Menerapkan sumber/konfigurasi baru...")
                time.sleep(1)
            else:
                log("[Watchdog] Reconnect otomatis dalam 4 detik...")
                self.update_status("RECONNECTING", "Menyambung ulang sumber...")
                self.stop_event.wait(4)

        self.update_status("STOPPED", "Sesi selesai dengan aman")
        log("[Watchdog] Selesai total.")


def main():
    gist_id = (os.environ.get("GIST_ID") or "").strip()
    token = (os.environ.get("HAS_GIST_TOKEN") or "").strip()
    secret_key = (os.environ.get("HAS_SECRET_KEY") or "").strip()
    if not gist_id or not token or not secret_key:
        log("[Fatal] GIST_ID / HAS_GIST_TOKEN / HAS_SECRET_KEY belum diset.")
        sys.exit(1)

    ctrl = LiveController(gist_id, token, secret_key)

    def handle_sig(signum, frame):
        log(f"[Signal] Menerima sinyal {signum}, menutup siaran...")
        ctrl.stop_event.set()
        ctrl.kill_active()

    signal.signal(signal.SIGTERM, handle_sig)
    signal.signal(signal.SIGINT, handle_sig)
    ctrl.start()


if __name__ == "__main__":
    main()
