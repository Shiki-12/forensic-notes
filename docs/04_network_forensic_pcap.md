# 04 — Network Packet Analysis (`tshark` & `capinfos`)

Kalau dapet file `.pcap` atau `.pcapng`, jangan langsung scroll paket satu-satu—bikin pusing sendiri apalagi kalau isinya ribuan frame. Biasanya gua cek dulu gambaran besarnya pakai `capinfos` sama `io,phs`, baru saring protokol yang nggak dienkripsi (HTTP, DNS, FTP) dan follow stream-nya.

---

## Challenge 1: `shark1.pcapng` (picoCTF 2021 — Wireshark doo dooo do doo)

### Info Singkat File / Sumber
- **Nama file:** `labs/04_network_pcap/shark1.pcapng` (1.5 MB)
- **Tipe:** pcapng capture file, 987 paket
- **Sumber:** `vivian-dai/PicoCTF2021-Writeup` (`Forensics/Wireshark doo dooo do doo/shark1.pcapng`)

### Langkah Analisis

Pertama gua cek statistik dasar pakai `capinfos` dan hierarki protokol pakai `tshark -q -z io,phs`. Dari 987 paket, hampir semuanya traffic TCP/HTTP (`wsman` / `mime_multipart`), tapi ada 2 frame mencolok bertipe `data-text-lines` di bawah HTTP.

```bash
capinfos -c -s -a -e shark1.pcapng && tshark -r shark1.pcapng -q -z io,phs
```

![Statistik capinfos dan protocol hierarchy shark1.pcapng](../screenshots/04_pcap_shark1_overview.png)

Karena `text/html` jarang muncul di antara traffic `wsman` tadi, gua saring paket HTTP yang `content_type`-nya mengandung `text/html`—langsung ketemu frame `827` dari `18.222.37.134` ke `192.168.38.104`. Pas di-follow TCP stream 5, isi responsnya:

`Gur synt vf cvpbPGS{c33xno00_1_f33_h_qrnqorrs}`

Pola `cvpbPGS{` ini ciri khas ROT13 dari `picoCTF{`. Gua decode langsung pakai `tr 'A-Za-z' 'N-ZA-Mn-za-m'`.

```bash
tshark -r shark1.pcapng -q -z follow,tcp,ascii,5 && echo 'Gur synt vf cvpbPGS{c33xno00_1_f33_h_qrnqorrs}' | tr 'A-Za-z' 'N-ZA-Mn-za-m'
```

![Follow TCP stream 5 dan decode ROT13 pada shark1.pcapng](../screenshots/04_pcap_shark1_stream5.png)

Selain pakai `tshark` di terminal, gua juga sempat buka `shark1.pcapng` langsung di Wireshark GUI pakai fitur *Follow TCP Stream*. Pas pertama kebuka di `tcp.stream eq 0`, isinya masih traffic WinRM/WSMan terenkripsi (`application/http-kerberos-session-encrypted`), jadi kelihatan banget bedanya pas lanjut pindah stream sampai ketemu isi HTTP plaintext utuh di stream 5.

![Tampilan Follow TCP Stream langsung di Wireshark GUI untuk shark1.pcapng](../screenshots/04_wireshark_gui_asli.png)

### Hasil / Flag yang Didapat
`picoCTF{p33kab00_1_s33_u_deadbeef}`

---

## Challenge 2: `flag_4.pcap` (CTFlearn — A Capture of a Flag)

### Info Singkat File / Sumber
- **Nama file:** `labs/04_network_pcap/flag_4.pcap` (3.1 MB)
- **Tipe:** pcapng capture file (berekstensi `.pcap`), 7.107 paket
- **Sumber:** `ShundaZhang/CTF` (`CTFlearn/forensics/a_capture_of_a_flag/flag_4.pcap`)

### Langkah Analisis

File ini jauh lebih ramai—ada 7.107 paket campur RDP/UDP, DNS, TLS, SMB2, dan 130 frame HTTP. Untungnya `tshark` bikin proses nyaring cepat banget.

```bash
file flag_4.pcap && capinfos -c -s -a -e flag_4.pcap && tshark -r flag_4.pcap -q -z io,phs | head -n 22
```

![Ringkasan capinfos dan protokol dominan flag_4.pcap](../screenshots/04_pcap_flag4_overview.png)

Gua mulai dari traffic yang plaintext dulu (HTTP & DNS). Pas cek request `http.request.method == "GET"` yang membawa parameter query (`msg=`), langsung nongol frame `247` dari `10.50.203.75` menuju `185.21.216.190` dengan URL:

`http://www.hazzy.co.uk/?msg=ZmxhZ3tBRmxhZ0luUENBUH0=`

Ujungnya ada `=` dan formatnya Base64 banget. Langsung gua pipe ke `base64 -d`, langsung kebaca flag-nya.

```bash
tshark -r flag_4.pcap -Y 'http.request.method == "GET" && http.request.uri contains "msg="' -T fields -e frame.number -e ip.src -e ip.dst -e http.request.full_uri
echo 'ZmxhZ3tBRmxhZ0luUENBUH0=' | base64 -d; echo
```

![Filter HTTP GET query msg dan decode Base64 pada flag_4.pcap](../screenshots/04_pcap_flag4_http.png)

### Hasil / Flag yang Didapat
`flag{AFlagInPCAP}`

---

## Challenge 3: Ekstraksi File dari HTTP (`http_transfer.pcap`)

### Info Singkat File / Sumber
- **Nama file:** `labs/04_network_pcap/http_transfer.pcap` (20 paket)
- **Sumber:** Simulasi traffic HTTP lokal dibuat pakai Scapy buat latihan `--export-objects`

### Langkah Analisis

Di soal forensik jaringan, nggak jarang ada file teks, zip, atau gambar yang dikirim lewat HTTP biasa. Daripada reassemble stream satu-satu, `tshark` punya flag `--export-objects http,<folder_tujuan>` yang langsung narik semua file utuh ke folder.

Pas gua jalanin ke `http_transfer.pcap`, langsung keluar dua file (`index.html` dan `secret_note.txt`). Begitu `secret_note.txt` dibaca, kode verifikasinya langsung ketemu.

```bash
tshark -q -r http_transfer.pcap --export-objects http,http_obj && ls -lh http_obj && cat http_obj/secret_note.txt
```

![Ekstraksi objek file HTTP memakai tshark --export-objects](../screenshots/04_pcap_http_export.png)

### Hasil / Flag yang Didapat
`LKS{http_3xp0rt_0bj3cts_ok}`

---

## Challenge 4: DNS Exfiltration & Kredensial FTP (`dns_ftp_leak.pcap`)

### Info Singkat File / Sumber
- **Nama file:** `labs/04_network_pcap/dns_ftp_leak.pcap` (19 paket)
- **Sumber:** Simulasi traffic DNS & FTP plaintext lokal dibuat pakai Scapy

### Langkah Analisis

1. **DNS Exfiltration (`dns.qry.name`):**
   Pas gua saring query DNS yang mengarah ke domain mencurigakan `exfil.lab.local`, kelihatan pola subdomain berurutan (`01.<hex>`, `02.<hex>`, dst). Tinggal ambil kolom kedua pakai `awk -F.`, buang newline, terus ubah dari hex ke ASCII pakai `xxd -r -p`.

```bash
tshark -r dns_ftp_leak.pcap -Y 'dns.qry.name contains "exfil.lab.local"' -T fields -e dns.qry.name | awk -F. '{print $2}' | tr -d '\n' | xxd -r -p; echo
```

![Deteksi query DNS exfiltration dan decode hex ke ASCII](../screenshots/04_pcap_dns_exfil.png)

2. **Kredensial FTP Cleartext:**
   Karena FTP jalan di port 21 tanpa enkripsi, username, password, sampai nama file yang diambil langsung kebaca terang-terangan lewat filter `ftp.request.command || ftp.response.code`.

```bash
tshark -r dns_ftp_leak.pcap -Y 'ftp.request.command || ftp.response.code' -T fields -e frame.number -e ip.src -e ip.dst -e ftp.request.command -e ftp.request.arg -e ftp.response.code -e ftp.response.arg
```

![Ekstraksi username password dan aktivitas RETR pada traffic FTP](../screenshots/04_pcap_ftp_creds.png)

### Hasil / Flag yang Didapat
- DNS Exfiltration: `LKS{dns_3xf1l_tsh4rk_c4ught}`
- Kredensial FTP: `USER backup_ops` / `PASS LksFtp!2026` (ambil file `db_dump.sql`)

---

## Cheatsheet Command Kepake

```bash
capinfos -c -s -a -e <file.pcap>                                   # Ringkasan jumlah paket, ukuran, dan durasi
tshark -r <file.pcap> -q -z io,phs                                 # Peta protokol di dalam capture
tshark -q -r <file.pcap> --export-objects http,<folder_out>        # Tarik otomatis file yang lewat HTTP
tshark -r <file.pcap> -Y "dns.qry.name" -T fields -e dns.qry.name  # Pantau DNS query / deteksi exfiltration subdomain
tshark -r <file.pcap> -Y "ftp.request.command"                     # Saring login/perintah FTP plaintext
tshark -r <file.pcap> -q -z follow,tcp,ascii,<id>                  # Baca utuh isi percakapan satu TCP stream
```

## Catatan Singkat

Di file capture besar, `tshark -q -z io,phs` selalu jadi kompas paling enak sebelum nulis filter. Cek traffic plaintext (HTTP, DNS query, FTP) duluan—baru masuk ke `follow,tcp,ascii,<stream>` pas ketemu frame yang kelihatan nyasar dari noise utama.
