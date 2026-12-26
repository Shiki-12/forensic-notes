# 03 — File Carving (`binwalk`, `foremost` & `xxd`)

File carving ini kepake banget pas satu file gambar ternyata "numpangin" file lain di dalamnya (polyglot / appended archive / file berlapis), atau pas header file-nya sengaja dirusak biar nggak kebuka di viewer biasa.

---

## Challenge 1: `binwalk_sample.jpg` (CTFlearn — Binwalk) & `hideme.png` (picoCTF 2023 — hideme)

### Info Singkat File / Sumber
- **Nama file:**
  - `labs/03_file_carving/binwalk_sample.jpg` (161 KB) — aslinya PNG!
  - `labs/03_file_carving/hideme.png` (42 KB) — PNG + ZIP tersembunyi
- **Sumber:**
  - `ShundaZhang/CTF` (`CTFlearn/forensics/binwalk/1487397389.jpg`)
  - `noamgariani11/picoCTF-2023-Writeup` (`Forensics/hideme/flag (2).png`)

### Langkah Analisis

Pertama gua cek tipe asli sama scan signature pakai `binwalk`. Kelihatan dua hal menarik sekaligus:
- `binwalk_sample.jpg` dan `dolls.jpg` ternyata ekstensinya nipu—dua-duanya sebenernya PNG.
- Di `binwalk_sample.jpg`, ada **PNG kedua** nyangkut di offset `153493` (`0x25795`).
- Di `hideme.png`, ada **arsip ZIP** mulai offset `39739` (`0x9B3B`) yang isinya folder `secret/flag.png`.

```bash
file *.jpg *.png && binwalk binwalk_sample.jpg && binwalk hideme.png
```

![Pengecekan tipe file dan hasil scan binwalk](../screenshots/03_carve_binwalk_scan.png)

Biar yakin bukan false positive dari `binwalk`, gua intip langsung magic bytes di kedua offset tadi pakai `xxd`:
- Offset `0x25795` di `binwalk_sample.jpg` beneran diawali `89 50 4E 47 0D 0A 1A 0A` (`.PNG....`) plus chunk `IHDR`.
- Offset `0x9b3b` di `hideme.png` beneran diawali `50 4B 03 04` (`PK..`) lalu nama entry `secret/`.

```bash
xxd -s 0x25795 -l 48 binwalk_sample.jpg && xxd -s 0x9b3b -l 48 hideme.png
```

![Verifikasi magic bytes PNG dan ZIP dengan xxd](../screenshots/03_carve_xxd_headers.png)

Habis itu gua carving kedua file pakai `foremost` (sekalian buktiin cara kerja `foremost` yang langsung bikin folder per ekstensi plus `audit.txt`).
- Pada `hideme.png`, `foremost` misahin `00000000.png` (38 KB) dan `00000077.zip` (3 KB) berisi `secret/flag.png`.

```bash
foremost -i hideme.png -o /tmp/forensic_tmp/f_hideme && cat /tmp/forensic_tmp/f_hideme/audit.txt && unzip -l /tmp/forensic_tmp/f_hideme/zip/00000077.zip
```

![Hasil carving foremost dan isi arsip ZIP hideme.png](../screenshots/03_carve_foremost_extract.png)

- Pada `binwalk_sample.jpg`, `foremost` langsung memisahkan dua PNG utuh (`00000000.png` 150 KB dan `00000299.png` 12 KB) sesuai offset yang tadi ketemu.

```bash
foremost -i binwalk_sample.jpg -o /tmp/forensic_tmp/f_binwalk && cat audit.txt && ls -lh png/
```

![Hasil carving foremost pada binwalk_sample.jpg](../screenshots/03_carve_foremost_binwalk.png)

Ini hasil visual dari dua gambar flag yang berhasil di-carving:

![Gambar flag hasil carving dari binwalk_sample.jpg](../screenshots/03_carve_binwalk_flag.png)

![Gambar flag hasil carving dari hideme.png](../screenshots/03_carve_hideme_flag.png)

### Hasil / Flag yang Didapat
- `binwalk_sample.jpg` → `ABCTF{b1nw4lk_is_us3ful}`
- `hideme.png` → `picoCTF{Hiddinng_An_imag3_within_@n_ima9e_ad9f6587}`

---

## Challenge 2: `dolls.jpg` (picoCTF 2021 — Matryoshka doll)

### Info Singkat File / Sumber
- **Nama file:** `labs/03_file_carving/dolls.jpg` (637 KB)
- **Tipe:** PNG image data (berekstensi `.jpg`), berisi ZIP berlapis
- **Sumber:** `vivian-dai/PicoCTF2021-Writeup` (`Forensics/Matryoshka doll/dolls.jpg`)

### Langkah Analisis

Dari hasil `binwalk dolls.jpg`, kelihatan ada arsip ZIP di offset `0x4286C` yang berisi `base_images/2_c.jpg`. Pas gua unzip berantai sampai lapisan keempat:
`dolls.jpg` → `base_images/2_c.jpg` → `base_images/3_c.jpg` → `base_images/4_c.jpg` → `flag.txt`.

Pas isi `flag.txt` dibuka, teksnya dipisah spasi per huruf, jadi tinggal dibersihin pakai `tr -d ' '` biar flag-nya utuh.

```bash
binwalk dolls.jpg && find dolls_deep -type f && cat dolls_deep/l4/flag.txt
```

![Scan binwalk dan ekstraksi berantai 4 lapis dolls.jpg](../screenshots/03_carve_dolls_nested.png)

### Hasil / Flag yang Didapat
`picoCTF{e3f378fe6c1ea7f6bc5ac2c3d6801c1f}`

---

## Challenge 3: Perbaikan Header Rusak (`corrupted_evidence.png`)

### Info Singkat File / Sumber
- **Nama file:** `labs/03_file_carving/corrupted_evidence.png`
- **Sumber:** Simulasi lab mandiri buat latihan perbaiki *broken magic bytes* PNG

### Langkah Analisis

Kadang file barang bukti nggak bisa dibuka dan `file` cuma nyebut `data`. Pas gua cek pakai `xxd -l 48` dan `pngcheck`, ketahuan banget chunk `IHDR` di byte `0x0C` masih utuh, tapi 8 byte pertamanya rusak jadi `de ad be ef 00 00 1a 0a`.

```bash
file corrupted_evidence.png && xxd -l 48 corrupted_evidence.png && pngcheck corrupted_evidence.png
```

![Header PNG rusak terdeteksi dari xxd dan pngcheck](../screenshots/03_carve_header_broken.png)

Signature PNG standar wajib diawali `89 50 4E 47 0D 0A 1A 0A`. Gua timpa ulang 8 byte pertama itu pakai Python ke file baru `repaired_evidence.png`. Begitu dicek lagi pakai `file` dan `pngcheck`, langsung statusnya `OK` dan gambarnya bisa dibuka normal.

```bash
python3 -c "d=bytearray(open('corrupted_evidence.png','rb').read()); d[:8]=bytes.fromhex('89504e470d0a1a0a'); open('repaired_evidence.png','wb').write(d)" && file repaired_evidence.png && pngcheck repaired_evidence.png
```

![Header PNG setelah diperbaiki dan lolos verifikasi pngcheck](../screenshots/03_carve_header_fixed.png)

![Isi gambar bukti setelah magic bytes diperbaiki](../screenshots/03_carve_repaired_flag.png)

### Hasil / Flag yang Didapat
`LKS{m4g1c_byt3s_png_f1x3d}`

---

## Cheatsheet Command Kepake

```bash
binwalk <file>                           # Scan signature file tersembunyi beserta offset desimal/hex
binwalk -e <file>                        # Ekstrak otomatis file yang terdeteksi binwalk
foremost -i <file> -o <folder_output>    # Carving file berbasis header/footer lengkap dengan audit.txt
xxd -s 0x<offset> -l 48 <file>           # Cek magic bytes (PNG: 89 50 4E 47, ZIP: 50 4B 03 04)
pngcheck <file.png>                      # Validasi struktur header & CRC chunk PNG
unzip -l <file>                          # Intip isi ZIP yang nempel di belakang gambar
```

## Catatan Singkat

`binwalk` enak buat nyapu cepat daftar signature/offset aneh, sementara `foremost` rapi banget buat langsung misahin file per ekstensi beserta log `audit.txt`. Kalau nemu file nggak dikenali (`data`), selalu cek 16–32 byte pertamanya pakai `xxd` sebelum panik—siapa tahu cuma magic bytes-nya yang diganti.
