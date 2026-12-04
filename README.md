# HasProject

Studio live streaming berbasis Android APK + GitHub Actions (Runner Publik 4 vCPU / 16 GB RAM) dengan FFmpeg 9.1 Static Build GPL, **Multi-Action Paralel**, Watchdog Restart Cepat, dan Enkripsi AES-256-GCM.

## Fitur Multi-Action Paralel
Setiap kali kamu menekan **GO LIVE (ACTION BARU)**, aplikasi membuat Secret Gist unik baru dan memicu GitHub Action baru dengan runner 4 vCPU terpisah. Di tab **Proses**, kamu dapat memilih masing-masing sesi untuk memantau status, melakukan **Ganti Sumber (Restart Cepat)**, atau **STOP SESI INI** tanpa mengganggu siaran paralel lain yang sedang berjalan.

## Pengaturan Rahasia (Wajib untuk Repo Publik)
Buka **Settings -> Secrets and variables -> Actions -> New repository secret**, lalu tambahkan:
1. `APP_SECRET` : Password enkripsi bebas (harus sama dengan yang dimasukkan di menu **Akun** aplikasi HasProject).
2. `GIST_TOKEN` : GitHub Personal Access Token (PAT) dengan izin `gist` (agar Watchdog dapat menulis status ringkas & `GITHUB_RUN_ID` ke tab Proses).

## Unduh APK
Setiap kali repo di-push, workflow **Build HasProject APK** otomatis mengompilasi `HasProject.apk` dalam ~2 menit. Unduh lewat menu **Releases -> latest-apk** atau **Actions -> Build HasProject APK -> Artifacts**.
