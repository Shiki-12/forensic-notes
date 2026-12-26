# Digital Forensics Lab Notes (Pemetaan LKS)

Catatan praktik pribadi 6 dari 8 topik prioritas Digital Forensics yang gua kerjain langsung di WSL Kali Linux (`shiki`), lengkap dengan sampel latihan, bukti tangkapan layar terminal asli, gambar hasil carving, dan cheatsheet singkat buat persiapan LKS.

## Daftar Topik & Progres (6/8 — 75%)

| # | Topik | Fokus Tools & Teknik | Status | Dokumentasi |
|---|---|---|---|---|
| 01 | Metadata Analysis | `exiftool`, `strings -el`, `unzip -p`, `file` (gambar & `.docx`) | Selesai | [01_metadata_exiftool_strings.md](docs/01_metadata_exiftool_strings.md) |
| 02 | Steganography | `steghide`, `zsteg`, `pngcheck`, Unicode homoglyph, WAV LSB, EOF XOR | Selesai | [02_steganography.md](docs/02_steganography.md) |
| 03 | File Carving | `binwalk`, `foremost`, `xxd`, perbaikan magic bytes PNG | Selesai | [03_file_carving.md](docs/03_file_carving.md) |
| 04 | Network Packet Analysis | `tshark`, `capinfos`, `--export-objects http`, DNS exfil, FTP | Selesai | [04_network_forensic_pcap.md](docs/04_network_forensic_pcap.md) |
| 05 | OS Forensic Artifacts | `sqlite3` (Chromium History/WebKit epoch), `auth.log`, `.bash_history` | Selesai | [05_os_forensic_artifacts.md](docs/05_os_forensic_artifacts.md) |
| 06 | Windows Registry Analysis | `hivexsh`, `hivexget`, `regripper`, `Run`/`RunOnce`, `UserAssist` ROT13 | Selesai | [06_registry_analysis.md](docs/06_registry_analysis.md) |

## Ringkasan Temuan & Flag Terverifikasi

| Topik | Kasus / Sampel | Sumber | Hasil / Flag |
|---|---|---|---|
| Metadata | `cat.jpg` | `vivian-dai/PicoCTF2021-Writeup` | `picoCTF{the_m3tadata_1s_modified}` |
| Metadata | `exif_sample.jpg` | `ShundaZhang/CTF` | `flag{3l1t3_3x1f_4uth0r1ty_dud3br0}` |
| Metadata | `laporan_insiden.docx` | Simulasi lab mandiri | `LKS{d0cx_m3t4d4t4_b0ngk4r}`, `LKS{utf16_str1ngs_d1_d0cx}` |
| Steganography | `MountainMan.jpg` | `ShundaZhang/CTF` | `CTFlearn{Ubuntu_r0ck5}` |
| Steganography | `smiling.png` | `ShundaZhang/CTF` | `CTFlearn{ascii_pixel_flag}` |
| Steganography | Twitter Secret Messages | Root-Me (catatan asli + verifikasi) | `grand central terminal` |
| Steganography | `lab_lsb.png` & `lab_steghide.jpg` | Eksperimen bikin & bongkar sendiri | `LKS{lsb_zst3g_rbg_pl4n3_ok}`, `LKS{st3gh1d3_p4ssphr4s3_d4r1_m3t4d4t4}` |
| Steganography | `lab_audio_stego.wav` | Eksperimen mandiri | `LKS{wav_lsb_aud10_st3g0_ok}` |
| File Carving | `binwalk_sample.jpg` | `ShundaZhang/CTF` | `ABCTF{b1nw4lk_is_us3ful}` |
| File Carving | `hideme.png` | `noamgariani11/picoCTF-2023-Writeup` | `picoCTF{Hiddinng_An_imag3_within_@n_ima9e_ad9f6587}` |
| File Carving | `dolls.jpg` | `vivian-dai/PicoCTF2021-Writeup` | `picoCTF{e3f378fe6c1ea7f6bc5ac2c3d6801c1f}` |
| File Carving | `corrupted_evidence.png` | Simulasi lab mandiri | `LKS{m4g1c_byt3s_png_f1x3d}` |
| Network PCAP | `shark1.pcapng` | `vivian-dai/PicoCTF2021-Writeup` | `picoCTF{p33kab00_1_s33_u_deadbeef}` |
| Network PCAP | `flag_4.pcap` | `ShundaZhang/CTF` | `flag{AFlagInPCAP}` |
| Network PCAP | `http_transfer.pcap` | Simulasi Scapy | `LKS{http_3xp0rt_0bj3cts_ok}` |
| Network PCAP | `dns_ftp_leak.pcap` | Simulasi Scapy | `LKS{dns_3xf1l_tsh4rk_c4ught}`, `backup_ops` / `LksFtp!2026` |
| OS Forensic | `History` (SQLite) | Simulasi lab mandiri | `LKS{br0ws3r_h1st0ry_w3bk1t}` |
| OS Forensic | `auth.log` & `bash_history.txt` | Simulasi lab mandiri | IP `185.220.101.45`, `LKS{lin1x_log_b4sh_tr4c3s}` |
| Registry | `SYSTEM` (binary hive) | `williballenthin/python-registry` | Host `HOME`, DHCP `10.0.2.15`, `Russian Standard Time` |
| Registry | `ntuser_software_sim.reg` | Simulasi lab mandiri | `LKS{r3v1_run_p1rc1st3nce}`, `svc_upd.exe` (`run_count=3`) |

## Struktur Catatan

```text
.
├── README.md
├── docs/
│   ├── 01_metadata_exiftool_strings.md
│   ├── 02_steganography.md
│   ├── 03_file_carving.md
│   ├── 04_network_forensic_pcap.md
│   ├── 05_os_forensic_artifacts.md
│   └── 06_registry_analysis.md
└── screenshots/
```

Semua latihan ini gua kerjain langsung di WSL Kali Linux Rolling, tanpa tools brute-force password kayak `stegseek` atau `stegcracker`.
