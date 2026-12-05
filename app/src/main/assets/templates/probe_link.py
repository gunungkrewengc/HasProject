#!/usr/bin/env python3
"""
HasStudio v4.9 — Server Link Diagnostic Probe (scripts/probe_link.py)
Berjalan pada workflow terpisah (.github/workflows/probe-link.yml) agar 0% mengganggu live aktif.
Menguji otomatis seluruh skenario dari paling ringan ke paling kompleks, lalu mengembalikan
diagnosis lengkap + command persis yang terbukti berhasil + resep opt-in ke Secret Gist tes.
"""

import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import time
import urllib.parse

import requests
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

UA_CHROME = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

HEADER_CANDIDATES = [
    ("pstatic.net", "https://chzzk.naver.com/", "https://chzzk.naver.com"),
    ("chzzk.naver.com", "https://chzzk.naver.com/", "https://chzzk.naver.com"),
    ("bilivideo", "https://live.bilibili.com/", "https://live.bilibili.com"),
    ("bilibili.com", "https://live.bilibili.com/", "https://live.bilibili.com"),
    ("vidio.com", "https://www.vidio.com/", "https://www.vidio.com"),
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
    print(f"[Probe {time.strftime('%H:%M:%S')}] {msg}", flush=True)


def mask_url(url: str) -> str:
    try:
        p = urllib.parse.urlsplit(url)
        path = p.path or ""
        if len(path) > 32:
            path = path[:20] + "..." + path[-8:]
        return f"{p.scheme}://{p.netloc}{path}" + ("?<redacted>" if p.query else "")
    except Exception:
        return "<url>"


def decrypt_aes_gcm(b64_data: str, passphrase: str) -> dict:
    raw = base64.b64decode(b64_data.strip())
    if len(raw) < 45 or raw[0] != 1:
        raise ValueError("Format enkripsi tidak valid")
    salt, iv, ct = raw[1:17], raw[17:29], raw[29:]
    key = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, 100000, dklen=32)
    return json.loads(AESGCM(key).decrypt(iv, ct, None).decode("utf-8"))


def encrypt_aes_gcm(obj: dict, passphrase: str) -> str:
    pt = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    salt, iv = os.urandom(16), os.urandom(12)
    key = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, 100000, dklen=32)
    ct = AESGCM(key).encrypt(iv, pt, None)
    return base64.b64encode(b"\x01" + salt + iv + ct).decode("ascii")


def gist_headers(token: str) -> dict:
    return {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }


def normalize_cloud_url(url: str) -> str:
    u = (url or "").strip()
    m = re.match(r"https?://github\.com/([^/]+)/([^/]+)/blob/(.+)", u)
    if m:
        return f"https://raw.githubusercontent.com/{m.group(1)}/{m.group(2)}/{m.group(3)}"
    m = re.search(r"drive\.google\.com/file/d/([a-zA-Z0-9_-]+)", u)
    if m:
        return f"https://drive.google.com/uc?export=download&id={m.group(1)}"
    if "dropbox.com" in u:
        if "dl=0" in u:
            return u.replace("dl=0", "dl=1")
        if "dl=1" not in u:
            return u + ("&dl=1" if "?" in u else "?dl=1")
    return u


def guess_headers_for_url(url: str) -> dict:
    low = (url or "").lower()
    for pat, ref, orig in HEADER_CANDIDATES:
        if pat in low:
            return {"Referer": ref, "Origin": orig, "User-Agent": UA_CHROME}
    try:
        p = urllib.parse.urlsplit(url)
        if p.scheme and p.netloc:
            origin = f"{p.scheme}://{p.netloc}"
            return {"Referer": origin + "/", "Origin": origin, "User-Agent": UA_CHROME}
    except Exception:
        pass
    return {"User-Agent": UA_CHROME}


def detect_cookie_secret(url: str) -> tuple:
    low = (url or "").lower()
    for domains, ename in COOKIE_MAP:
        if any(d in low for d in domains):
            val = (os.environ.get(ename) or "").strip()
            if val:
                if not val.startswith("# Netscape"):
                    val = "# Netscape HTTP Cookie File\n" + val
                path = f"/tmp/probe_{ename.lower()}.txt"
                with open(path, "w", encoding="utf-8") as f:
                    f.write(val + "\n")
                return ename, path
            return ename, ""
    return "", ""


def ffprobe_inspect(media_url: str, hdrs: dict = None) -> tuple:
    cmd = ["ffprobe", "-v", "error", "-print_format", "json", "-show_format", "-show_streams"]
    if hdrs:
        h_str = "".join(f"{k}: {v}\r\n" for k, v in hdrs.items() if v)
        if h_str:
            cmd += ["-headers", h_str]
    cmd.append(media_url)
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=16)
        if p.returncode == 0 and p.stdout.strip():
            return True, json.loads(p.stdout), ""
        return False, {}, (p.stderr or f"exit {p.returncode}").strip()[:140]
    except subprocess.TimeoutExpired:
        return False, {}, "ffprobe timeout (16s)"
    except Exception as e:
        return False, {}, str(e)[:120]


def summarize_ffprobe(info: dict) -> dict:
    streams = info.get("streams") or []
    fmt = info.get("format") or {}
    v = next((s for s in streams if s.get("codec_type") == "video"), None)
    a = next((s for s in streams if s.get("codec_type") == "audio"), None)
    vcodec = (v.get("codec_name") if v else "") or "-"
    acodec = (a.get("codec_name") if a else "") or "-"
    width = int(v.get("width") or 0) if v else 0
    height = int(v.get("height") or 0) if v else 0
    fps_raw = (v.get("avg_frame_rate") or v.get("r_frame_rate") or "0/1") if v else "0/1"
    fps = 0.0
    try:
        num, den = fps_raw.split("/")
        if float(den) > 0:
            fps = round(float(num) / float(den), 1)
    except Exception:
        pass
    dur = 0.0
    try:
        dur = float(fmt.get("duration") or 0)
    except Exception:
        pass
    fmt_name = fmt.get("format_name") or ""
    is_live = (dur <= 0 or "hls" in fmt_name or "mpegts" in fmt_name)
    copy_ok = (vcodec.lower() in ("h264", "avc1") and acodec.lower() in ("aac", "-"))
    return {
        "vcodec": vcodec,
        "acodec": acodec,
        "width": width,
        "height": height,
        "fps": fps,
        "duration": round(dur, 1),
        "format": fmt_name,
        "isLive": is_live,
        "copyOk": copy_ok,
    }


def pull_test_ffmpeg(media_url: str, hdrs: dict, seconds: int = 5) -> dict:
    cmd = ["ffmpeg", "-hide_banner", "-loglevel", "error", "-y"]
    if hdrs:
        h_str = "".join(f"{k}: {v}\r\n" for k, v in hdrs.items() if v)
        if h_str:
            cmd += ["-headers", h_str]
    cmd += ["-i", media_url, "-t", str(seconds), "-c", "copy", "-f", "null", "-"]
    t0 = time.monotonic()
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=22)
        dt = max(0.1, time.monotonic() - t0)
        ok = (p.returncode == 0)
        eof_suspect = ok and (dt < 1.8)
        return {
            "ok": ok and not eof_suspect,
            "wallSec": round(dt, 2),
            "speed": round(seconds / dt, 2) if ok else 0.0,
            "eofSuspect": eof_suspect,
            "error": "" if ok else (p.stderr or f"exit {p.returncode}").strip()[:120],
        }
    except subprocess.TimeoutExpired:
        return {"ok": False, "wallSec": 22.0, "speed": 0.0, "eofSuspect": False, "error": "timeout 22s"}


def pull_test_streamlink(media_url: str, hdrs: dict, seconds: int = 5) -> dict:
    sl_cmd = [
        "streamlink", "--stdout", "--loglevel", "error",
        "--stream-segment-threads", "4", "--ringbuffer-size", "16M",
    ]
    for k, v in (hdrs or {}).items():
        if v:
            sl_cmd += ["--http-header", f"{k}={v}"]
    target = f"hlsvariant://{media_url}" if ".m3u8" in media_url.lower() else media_url
    sl_cmd += [target, "best"]
    ff_cmd = ["ffmpeg", "-hide_banner", "-loglevel", "error", "-y", "-i", "pipe:0", "-t", str(seconds), "-c", "copy", "-f", "null", "-"]

    t0 = time.monotonic()
    sl = None
    ff = None
    try:
        sl = subprocess.Popen(sl_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        ff = subprocess.Popen(ff_cmd, stdin=sl.stdout, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        sl.stdout.close()
        _, ff_err = ff.communicate(timeout=24)
        dt = max(0.1, time.monotonic() - t0)
        ok = (ff.returncode == 0)
        eof_suspect = ok and (dt < 1.8)
        return {
            "ok": ok and not eof_suspect,
            "wallSec": round(dt, 2),
            "speed": round(seconds / dt, 2) if ok else 0.0,
            "eofSuspect": eof_suspect,
            "error": "" if ok else (ff_err or f"exit {ff.returncode}").strip()[:120],
        }
    except subprocess.TimeoutExpired:
        return {"ok": False, "wallSec": 24.0, "speed": 0.0, "eofSuspect": False, "error": "timeout 24s"}
    except Exception as e:
        return {"ok": False, "wallSec": 0.0, "speed": 0.0, "eofSuspect": False, "error": str(e)[:120]}
    finally:
        for pr in (ff, sl):
            if pr:
                try:
                    pr.terminate()
                    pr.wait(timeout=2)
                except Exception:
                    try:
                        pr.kill()
                    except Exception:
                        pass


def probe_image(url: str) -> dict:
    u = normalize_cloud_url(url)
    steps = []
    for label, hdrs, hmode in [
        ("HTTP Polos", {"User-Agent": UA_CHROME}, "off"),
        ("HTTP + Referer/Origin", guess_headers_for_url(u), "custom"),
    ]:
        t0 = time.monotonic()
        try:
            r = requests.get(u, headers=hdrs, timeout=14, allow_redirects=True)
            ms = int((time.monotonic() - t0) * 1000)
            if r.status_code == 200 and r.content:
                dst = "/tmp/probe_img.bin"
                with open(dst, "wb") as f:
                    f.write(r.content)
                ok, info, err = ffprobe_inspect(dst)
                if ok:
                    meta = summarize_ffprobe(info)
                    steps.append({"step": label, "ok": True, "note": f"HTTP 200 ({ms}ms) • {meta['width']}x{meta['height']} ({meta['vcodec']})"})
                    return {
                        "ok": True,
                        "status": "SIAP",
                        "summary": f"Gambar valid {meta['width']}x{meta['height']} ({meta['vcodec']}) • {label}",
                        "steps": steps,
                        "meta": meta,
                        "command": f"curl -fsSL '{u}' -o logo.png && ffprobe logo.png",
                        "recipe": {
                            "kind": "image",
                            "extractor": "direct",
                            "engine": "ffmpeg",
                            "headerMode": hmode,
                            "headers": {} if hmode == "off" else hdrs,
                        },
                    }
                steps.append({"step": label, "ok": False, "note": f"HTTP 200 tapi bukan gambar valid: {err}"})
            else:
                steps.append({"step": label, "ok": False, "note": f"HTTP {r.status_code} ({ms}ms)"})
        except Exception as e:
            steps.append({"step": label, "ok": False, "note": str(e)[:100]})
    return {
        "ok": False,
        "status": "GAGAL",
        "summary": "Gambar tidak bisa diakses atau bukan format valid dari IP server.",
        "steps": steps,
        "command": "",
        "recipe": None,
    }


def probe_text(url: str) -> dict:
    u = normalize_cloud_url(url)
    steps = []
    for label, hdrs, hmode in [
        ("Fetch Polos", {"User-Agent": UA_CHROME}, "off"),
        ("Fetch + Referer", guess_headers_for_url(u), "custom"),
    ]:
        t0 = time.monotonic()
        try:
            r = requests.get(u, headers=hdrs, timeout=14, allow_redirects=True)
            ms = int((time.monotonic() - t0) * 1000)
            if r.status_code == 200:
                txt = (r.text or "").strip()
                snippet = txt[:220] + ("..." if len(txt) > 220 else "")
                steps.append({"step": label, "ok": True, "note": f"HTTP 200 ({ms}ms) • {len(txt)} karakter"})
                return {
                    "ok": True,
                    "status": "SIAP",
                    "summary": f"Teks Cloud terbaca ({len(txt)} karakter) • {label}",
                    "textSnippet": snippet,
                    "steps": steps,
                    "command": f"curl -fsSL '{u}'",
                    "recipe": {
                        "kind": "text",
                        "extractor": "direct",
                        "engine": "ffmpeg",
                        "headerMode": hmode,
                        "headers": {} if hmode == "off" else hdrs,
                    },
                }
            steps.append({"step": label, "ok": False, "note": f"HTTP {r.status_code} ({ms}ms)"})
        except Exception as e:
            steps.append({"step": label, "ok": False, "note": str(e)[:100]})
    return {
        "ok": False,
        "status": "GAGAL",
        "summary": "File teks Cloud gagal dibaca dari IP server.",
        "steps": steps,
        "command": "",
        "recipe": None,
    }


def probe_media(url: str, kind: str = "video", quality: str = "best") -> dict:
    u = normalize_cloud_url(url)
    audio_only = (kind == "audio")
    steps = []
    ck_env, ck_path = detect_cookie_secret(u)
    fmt = "bestaudio[ext=m4a]/bestaudio/best" if audio_only else "b[protocol*=m3u8]/best[ext=mp4]/b"
    low = u.lower()

    winner = None  # dict(media_url, hdrs, headerMode, extractor, useCookies, useImpersonate, ytClient, meta)

    # Skenario 1: Direct ffprobe Polos
    ok, info, err = ffprobe_inspect(u, {})
    if ok and (info.get("streams") or []):
        meta = summarize_ffprobe(info)
        steps.append({"step": "1. Direct ffprobe (Polos)", "ok": True, "note": f"{meta['vcodec']}/{meta['acodec']} {meta['width']}x{meta['height']}"})
        winner = {
            "media_url": u, "hdrs": {}, "headerMode": "off", "extractor": "direct",
            "useCookies": False, "useImpersonate": False, "ytClient": "", "meta": meta,
        }
    else:
        steps.append({"step": "1. Direct ffprobe (Polos)", "ok": False, "note": err[:90] or "Bukan direct stream / butuh ekstraktor"})

    # Skenario 2: Direct ffprobe + Referer/Origin Fallback
    if not winner:
        cand_h = guess_headers_for_url(u)
        ok, info, err = ffprobe_inspect(u, cand_h)
        if ok and (info.get("streams") or []):
            meta = summarize_ffprobe(info)
            steps.append({"step": "2. Direct ffprobe + Header", "ok": True, "note": f"{meta['vcodec']}/{meta['acodec']} {meta['width']}x{meta['height']}"})
            winner = {
                "media_url": u, "hdrs": cand_h, "headerMode": "custom", "extractor": "direct",
                "useCookies": False, "useImpersonate": False, "ytClient": "", "meta": meta,
            }
        else:
            steps.append({"step": "2. Direct ffprobe + Header", "ok": False, "note": err[:90]})

    # Skenario 3-6: yt-dlp bertahap (Polos -> Cookie -> YT HLS client -> curl_cffi impersonate)
    yt_trials = [
        ("3. yt-dlp Polos", False, False, ""),
    ]
    if ck_path:
        yt_trials.append((f"4. yt-dlp + {ck_env}", True, False, ""))
    if "youtube.com" in low or "youtu.be" in low:
        yt_trials.append(("5. yt-dlp YouTube HLS (web_safari,tv)" + (f" + {ck_env}" if ck_path else ""), bool(ck_path), False, "web_safari,tv,web"))
    yt_trials.append(("6. yt-dlp + curl_cffi (Impersonate Chrome)", bool(ck_path), True, ""))

    for label, use_ck, use_imp, yt_cli in yt_trials:
        if winner:
            break
        cmd = ["yt-dlp", "--no-warnings", "--no-playlist", "--js-runtimes", "node"]
        if use_imp:
            cmd += ["--impersonate", "chrome"]
        if yt_cli:
            cmd += ["--extractor-args", f"youtube:player_client={yt_cli}"]
        if use_ck and ck_path:
            cmd += ["--cookies", ck_path]
        cmd += ["-f", fmt, "-g", u]
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=25)
            out = next((ln.strip() for ln in (p.stdout or "").splitlines() if ln.strip().startswith("http")), "")
            if p.returncode == 0 and out:
                ok_p, info_p, err_p = ffprobe_inspect(out, {})
                hdrs_used = {}
                hmode = "off"
                if not ok_p:
                    cand_h = guess_headers_for_url(out)
                    ok_p, info_p, err_p = ffprobe_inspect(out, cand_h)
                    if ok_p:
                        hdrs_used = cand_h
                        hmode = "custom"
                meta = summarize_ffprobe(info_p) if ok_p else {"vcodec": "?", "acodec": "?", "width": 0, "height": 0, "fps": 0, "isLive": ".m3u8" in out.lower(), "copyOk": False}
                steps.append({"step": label, "ok": True, "note": f"Tembus! {meta['vcodec']}/{meta['acodec']} {meta['width']}x{meta['height']}"})
                winner = {
                    "media_url": out, "hdrs": hdrs_used, "headerMode": hmode, "extractor": "yt-dlp",
                    "useCookies": use_ck, "useImpersonate": use_imp, "ytClient": yt_cli, "meta": meta,
                }
            else:
                e_msg = (p.stderr or p.stdout or f"exit {p.returncode}").strip().splitlines()[0][:100]
                steps.append({"step": label, "ok": False, "note": e_msg})
        except subprocess.TimeoutExpired:
            steps.append({"step": label, "ok": False, "note": "Timeout 25 detik"})

    if not winner:
        hint = "Link gagal diakses dari IP Azure US."
        if ck_env and not ck_path:
            hint += f" Secret {ck_env} masih kosong — coba unggah cookie di tab Akun."
        return {
            "ok": False,
            "status": "GAGAL",
            "summary": hint,
            "cookieMissing": ck_env if (ck_env and not ck_path) else "",
            "steps": steps,
            "command": "",
            "recipe": None,
        }

    # Uji Tarik Nyata 5 Detik (Streamlink vs FFmpeg langsung)
    m_url = winner["media_url"]
    m_hdr = winner["hdrs"]
    is_hls = (".m3u8" in m_url.lower()) or winner["meta"].get("isLive", False)

    ff_pull = pull_test_ffmpeg(m_url, m_hdr, 5)
    steps.append({
        "step": "7A. Uji Tarik 5 dtk (FFmpeg Langsung)",
        "ok": ff_pull["ok"],
        "note": f"Speed {ff_pull['speed']}x ({ff_pull['wallSec']}s)" if ff_pull["ok"] else f"Gagal/EOF: {ff_pull['error'] or 'EOF dini'}",
    })

    sl_pull = {"ok": False, "wallSec": 0, "speed": 0, "error": "dilewati (audio-only/non-HLS)"}
    if is_hls and not audio_only:
        sl_pull = pull_test_streamlink(m_url, m_hdr, 5)
        steps.append({
            "step": "7B. Uji Tarik 5 dtk (Streamlink -> FFmpeg)",
            "ok": sl_pull["ok"],
            "note": f"Speed {sl_pull['speed']}x ({sl_pull['wallSec']}s)" if sl_pull["ok"] else f"Gagal: {sl_pull['error']}",
        })

    # Pilih engine terbaik
    if sl_pull["ok"]:
        best_engine = "streamlink"
        best_pull = sl_pull
    elif ff_pull["ok"]:
        best_engine = "ffmpeg"
        best_pull = ff_pull
    else:
        best_engine = "streamlink" if (is_hls and not audio_only) else "ffmpeg"
        best_pull = ff_pull

    # Rakit Command Teruji siap salin
    cmd_parts = []
    if winner["extractor"] == "yt-dlp":
        yt_c = "yt-dlp --js-runtimes node"
        if winner["useImpersonate"]:
            yt_c += " --impersonate chrome"
        if winner["ytClient"]:
            yt_c += f" --extractor-args 'youtube:player_client={winner['ytClient']}'"
        if winner["useCookies"] and ck_env:
            yt_c += f" --cookies {ck_env.lower()}.txt"
        yt_c += f" -f '{fmt}' -g '{u}'"
        cmd_parts.append(f"MEDIA_URL=$({yt_c})")
        src_ref = '"$MEDIA_URL"'
    else:
        src_ref = f"'{u}'"

    if best_engine == "streamlink":
        sl_hdr_flags = "".join(f" --http-header '{k}={v}'" for k, v in m_hdr.items())
        tgt = f"hlsvariant://{src_ref}" if winner["extractor"] == "direct" and ".m3u8" in u.lower() else src_ref
        cmd_parts.append(
            f"streamlink --stdout --stream-segment-threads 4 --ringbuffer-size 32M{sl_hdr_flags} {tgt} best "
            f"| ffmpeg -re -i pipe:0 -c copy -f flv '<RTMP_URL>/<STREAM_KEY>'"
        )
    else:
        ff_hdr_flags = ""
        if m_hdr:
            hs = "".join(f"{k}: {v}\\r\\n" for k, v in m_hdr.items())
            ff_hdr_flags = f" -headers $'{hs}'"
        cmd_parts.append(
            f"ffmpeg -re -reconnect 1 -reconnect_streamed 1{ff_hdr_flags} -i {src_ref} -c copy -f flv '<RTMP_URL>/<STREAM_KEY>'"
        )

    meta = winner["meta"]
    mode_tag = "COPY OK" if meta.get("copyOk") else "DISARANKAN ENCODE"
    eng_label = "Streamlink + FFmpeg" if best_engine == "streamlink" else "FFmpeg Langsung"
    hdr_label = "Polos (Tanpa Header)" if winner["headerMode"] == "off" else "Pakai Header Referer/Origin"
    ck_label = ck_env if winner["useCookies"] else "Tidak perlu Cookie"
    res_label = f"{meta.get('width',0)}x{meta.get('height',0)}@{meta.get('fps',0)}fps" if meta.get("width") else "Audio/Stream"

    summary = f"{'Siap Live!' if best_pull['ok'] else 'Tembus tapi tarik 5 dtk lambat'} | {eng_label} | {hdr_label} | {ck_label} | {res_label} ({mode_tag})"

    return {
        "ok": True,
        "status": "SIAP" if best_pull["ok"] else "PERINGATAN",
        "summary": summary,
        "engineLabel": eng_label,
        "headerLabel": hdr_label,
        "cookieLabel": ck_label,
        "codecLabel": f"{meta.get('vcodec','-')}/{meta.get('acodec','-')} ({mode_tag})",
        "pullSpeed": f"{best_pull['speed']}x ({best_pull['wallSec']}s)",
        "meta": meta,
        "steps": steps,
        "command": "\n".join(cmd_parts),
        "recipe": {
            "kind": kind,
            "extractor": winner["extractor"],
            "engine": best_engine,
            "headerMode": winner["headerMode"],
            "headers": m_hdr,
            "useCookies": winner["useCookies"],
            "cookieSecret": ck_env if winner["useCookies"] else "",
            "useImpersonate": winner["useImpersonate"],
            "ytClient": winner["ytClient"],
            "mode": "live" if meta.get("isLive", True) else "vod",
            "copyOk": bool(meta.get("copyOk")),
        },
    }


def main():
    gist_id = (os.environ.get("GIST_ID") or "").strip()
    probe_id = (os.environ.get("PROBE_ID") or "").strip()
    token = (os.environ.get("HAS_GIST_TOKEN") or "").strip()
    secret_key = (os.environ.get("HAS_SECRET_KEY") or "").strip()
    if not gist_id or not token or not secret_key:
        log("Env GIST_ID / HAS_GIST_TOKEN / HAS_SECRET_KEY belum lengkap.")
        sys.exit(1)

    t_start = time.monotonic()
    r = requests.get(f"https://api.github.com/gists/{gist_id}", headers=gist_headers(token), timeout=15)
    r.raise_for_status()
    files = r.json().get("files", {})
    req = decrypt_aes_gcm(files["probe_req.enc"]["content"], secret_key)

    url = (req.get("url") or "").strip()
    kind = (req.get("kind") or "video").lower()
    quality = req.get("quality") or "best"
    log(f"Mulai tes kind={kind} target={mask_url(url)}")

    if kind == "image":
        res = probe_image(url)
    elif kind == "text":
        res = probe_text(url)
    else:
        res = probe_media(url, kind=kind, quality=quality)

    res["probe_id"] = probe_id or req.get("probe_id", "")
    res["elapsedSec"] = round(time.monotonic() - t_start, 1)
    res["ts"] = int(time.time())

    enc = encrypt_aes_gcm(res, secret_key)
    pr = requests.patch(
        f"https://api.github.com/gists/{gist_id}",
        headers=gist_headers(token),
        json={"files": {"probe_res.enc": {"content": enc}}},
        timeout=15,
    )
    pr.raise_for_status()
    log(f"Tes selesai dalam {res['elapsedSec']}s -> status={res.get('status')}")


if __name__ == "__main__":
    main()
