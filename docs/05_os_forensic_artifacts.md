# 05 — OS Forensic Artifacts (Browser SQLite & Linux Logs)

Kalau kejadian udah lewat dan bukti bukan lagi di paket jaringan atau gambar, biasanya jejak paling jujur ada di artefak sistem operasi: history browser (SQLite), log login (`auth.log`), sama riwayat command terminal (`.bash_history`).

---

## Challenge 1: Browser Artifact (`History` SQLite Chromium/Chrome)

### Info Singkat File / Sumber
- **Nama file:** `labs/05_os_forensic/History`
- **Tipe:** SQLite 3.x database (skema tabel `urls` dan `downloads` gaya Chromium/Chrome)
- **Sumber:** Simulasi artefak lab mandiri untuk latihan query SQLite & konversi WebKit timestamp

### Langkah Analisis

Pertama gua pastikan dulu `History` beneran database SQLite, terus intip daftar tabel dan struktur kolom `urls` pakai `sqlite3`.

```bash
file History && sqlite3 History '.tables' && sqlite3 History '.schema urls'
```

![Pengecekan format SQLite dan skema tabel urls pada History](../screenshots/05_os_sqlite_tables.png)

Hal yang paling sering bikin bingung pas baca database Chrome/Edge adalah angka waktu `last_visit_time` dan `start_time` yang panjang banget. Itu format **WebKit/Chromium epoch**: jumlah **mikrodetik** sejak `1601-01-01 00:00:00 UTC`. Supaya jadi tanggal normal di SQLite, tinggal dibagi `1000000` lalu dikurangi `11644473600` detik (selisih antara 1601 dan Unix epoch 1970).

Dari hasil query ke tabel `urls` dan `downloads`, kelihatan jelas urutan kejadiannya:
- `2026-12-20 14:42:11 UTC` — ngakses `http://185.220.101.45:8080/drop/readme.txt`
- `2026-12-20 14:43:07 UTC` — download `payload_tools.zip` (245.760 bytes) ke `C:\Users\shiki\Downloads\payload_tools.zip`
- `2026-12-20 14:45:29 UTC` — buka paste dengan parameter `k=LKS{br0ws3r_h1st0ry_w3bk1t}`

```bash
sqlite3 -header -column History "SELECT id, datetime((last_visit_time/1000000)-11644473600,'unixepoch') AS visit_utc, url FROM urls ORDER BY last_visit_time;"
```

![Query tabel urls dan downloads dengan konversi timestamp WebKit](../screenshots/05_os_sqlite_history.png)

### Hasil / Temuan Utama
- URL drop mencurigakan: `http://185.220.101.45:8080/drop/payload_tools.zip`
- Artefak URL flag: `LKS{br0ws3r_h1st0ry_w3bk1t}`

---

## Challenge 2: Linux Logs (`auth.log` & `bash_history.txt`)

### Info Singkat File / Sumber
- **Nama file:** `labs/05_os_forensic/auth.log` & `labs/05_os_forensic/bash_history.txt`
- **Sumber:** Simulasi log insiden SSH & jejak shell mandiri

### Langkah Analisis

Dari `auth.log`, gua cek dulu IP mana yang paling banyak gagal login SSH. Ketemu satu IP (`185.220.101.45`) yang nyoba brute-force 5 kali (ke user `admin`, `root`, `ops_admin`). Begitu gua saring baris `Accepted` dan `sudo:`, ketahuan user `ops_admin` akhirnya kebobolan di jam `14:38:24` dari IP yang sama, lalu sempat jalanin `sudo /usr/bin/cat /etc/shadow`.

```bash
grep 'Failed password' auth.log | awk '{print $(NF-3)}' | sort | uniq -c | sort -nr && grep -E 'Accepted|sudo:' auth.log
```

![Rekap percobaan gagal SSH, login berhasil, dan aksi sudo di auth.log](../screenshots/05_os_auth_log.png)

Lanjut gua cek jejak command di `bash_history.txt` (representasi `.bash_history` user). Kelihatan mulai dari nyari password di `config.php`, tarik skrip dari IP attacker yang sama (`185.220.101.45:8080`), bungkus config ke `/tmp/.cache_dump.tgz`, sampai nutup jejak pakai `history -c`. Ada juga string Base64 yang pas di-decode jadi `LKS{lin1x_log_b4sh_tr4c3s}`.

```bash
nl -ba bash_history.txt && echo 'TEtTe2xpbjF4X2xvZ19iNHNoX3RyNGMzc30=' | base64 -d; echo
```

![Inspeksi riwayat perintah bash dan decode Base64](../screenshots/05_os_bash_history.png)

### Hasil / Temuan Utama
- IP penyerang: `185.220.101.45` (5 gagal SSH lalu masuk sebagai `ops_admin`)
- Aktivitas kritis: `sudo cat /etc/shadow`, baca `config.php`, arsip ke `/tmp/.cache_dump.tgz`, lalu `history -c`
- Artefak Base64: `LKS{lin1x_log_b4sh_tr4c3s}`

---

## Cheatsheet Command Kepake

```bash
sqlite3 History ".tables"                                              # Lihat daftar tabel di database browser
sqlite3 -header -column History "SELECT datetime((last_visit_time/1000000)-11644473600,'unixepoch'), url FROM urls;"  # Konversi waktu Chromium
grep 'Failed password' auth.log | awk '{print $(NF-3)}' | sort | uniq -c | sort -nr   # Cari IP brute-force SSH
grep -E 'Accepted|sudo:' auth.log                                      # Cek login yang tembus & privilege escalation
nl -ba .bash_history                                                   # Baca urutan command shell lengkap dengan nomor baris
```

## Catatan Singkat

Selalu sambungin timeline antar artefak: di simulasi ini IP `185.220.101.45` yang brute-force SSH di `auth.log` juga muncul di `bash_history` dan `History` browser. Untuk database Chromium, hafalkan angka `11644473600` (selisih tahun 1601 ke 1970) biar konversi timestamp langsung beres di SQLite.
