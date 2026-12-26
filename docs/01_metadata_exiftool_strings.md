# 01 — Metadata Analysis (`exiftool` & `strings`)

Catatan latihan fokus ke metadata file gambar. Kadang file kelihatannya cuma foto biasa, tapi pas dibongkar tag EXIF/XMP atau teks mentahnya, ada info aneh yang nyelip di situ.

---

## Challenge 1: `cat.jpg` (picoCTF 2021 — Information)

### Info Singkat File / Sumber
- **Nama file:** `labs/01_metadata/cat.jpg` (858 KB)
- **Tipe:** JPEG image data, 2560x1598
- **Sumber:** `vivian-dai/PicoCTF2021-Writeup` (`Forensics/information/cat.jpg`)

### Langkah Analisis

Seperti biasa, gua mulai dari ngecek ukuran sama tipe file aslinya dulu biar yakin ekstensinya nggak nipu. Dua file di folder ini ternyata dua-duanya JPEG valid.

```bash
ls -lh && file cat.jpg exif_sample.jpg
```

![Cek awal ukuran dan tipe file di folder metadata](../screenshots/01_meta_init.png)

Lanjut gua intip seluruh metadata `cat.jpg` pakai `exiftool`. Awalnya kelihatan standar aja sampai gua lihat bagian bawah ada tag `License` yang isinya string acak:

`cGljb0NURnt0aGVfbTN0YWRhdGFfMXNfbW9kaWZpZWR9`

```bash
exiftool cat.jpg
```

![Output exiftool cat.jpg menunjukkan tag License Base64](../screenshots/01_meta_cat_exiftool.png)

Lihat polanya—huruf besar-kecil campur angka tanpa spasi, terus diawali `cGljb0NUR` yang biasanya identik dengan `picoCTF{` dalam Base64. Gua langsung ambil value tag `License` aja pakai `-s -s -s` biar bersih, terus pipe ke `base64 -d`:

```bash
exiftool -s -s -s -License cat.jpg | base64 -d; echo
```

![Decode Base64 dari tag License cat.jpg](../screenshots/01_meta_cat_decode.png)

### Hasil / Flag yang Didapat
`picoCTF{the_m3tadata_1s_modified}`

---

## Challenge 2: `exif_sample.jpg` (CTFlearn — Exif)

### Info Singkat File / Sumber
- **Nama file:** `labs/01_metadata/exif_sample.jpg` (54 KB)
- **Tipe:** JPEG image data dengan Exif GPS-Data, 660x371
- **Sumber:** `ShundaZhang/CTF` (`CTFlearn/forensics/exif/1925458675.jpg`)

### Langkah Analisis

Dari output `file` di awal tadi, `exif_sample.jpg` udah ketahuan punya blok Exif plus `GPS-Data`. Gua langsung saring tag penting dari `exiftool` biar gampang dibaca. Di field `Owner Name`, flag-nya langsung nongol polos tanpa encoding apa-apa. Ada juga koordinat GPS (`77 deg 17' 2.62" S, 44 deg 4' 7.30" E`) yang sekalian gua catat.

Biar mastiin apakah `strings` juga bisa nangkep teks itu kalau lagi buru-buru pas lomba, gua sekalian tes `strings exif_sample.jpg | grep -i flag`—hasilnya sama, langsung ketemu satu baris itu juga.

```bash
exiftool exif_sample.jpg | grep -E 'File Name|Owner Name|GPS' && strings exif_sample.jpg | grep -i flag
```

![Output exiftool dan strings pada exif_sample.jpg](../screenshots/01_meta_exif_sample.png)

### Hasil / Flag yang Didapat
`flag{3l1t3_3x1f_4uth0r1ty_dud3br0}`

---

## Challenge 3: `laporan_insiden.docx` (Latihan Lab Mandiri — Dokumen Non-Gambar)

### Info Singkat File / Sumber
- **Nama file:** `labs/01_metadata/laporan_insiden.docx`
- **Tipe:** Microsoft Word 2007+ (struktur container ZIP + XML)
- **Sumber:** Simulasi lab mandiri lokal buat latihan bongkar metadata dokumen non-gambar

### Langkah Analisis

Soal forensik nggak melulu gambar—kadang yang dikasih file `.docx` atau `.pdf`. Karena `.docx` aslinya adalah arsip ZIP berisi file XML, gua cek pakai `file` dan `exiftool` dulu. Dari tag `Keywords`, langsung ketahuan ada flag `LKS{d0cx_m3t4d4t4_b0ngk4r}`, plus `Description` ngasih petunjuk buat cek comment internal sama note UTF-16.

```bash
file laporan_insiden.docx && exiftool laporan_insiden.docx | grep -E 'File Type|MIME|Title|Creator|Last Modified|Keywords|Description|Company|Create Date'
```

![Inspeksi tipe dan metadata XML dari laporan_insiden.docx](../screenshots/01_meta_docx_exiftool.png)

Karena `exiftool` nggak selalu nampilin semua isi dalam container `.docx`, gua lanjut cek daftar isinya pakai `unzip -l`. Kelihatan ada `word/comments.xml` dan file biner `word/embeddings/note_utf16.bin`.

- Isi `word/comments.xml` gua baca langsung tanpa ekstrak pakai `unzip -p laporan_insiden.docx word/comments.xml` — ketemu catatan staging `token_lab=staging_lks_2026`.
- Isi biner UTF-16LE-nya gua sapu pakai `strings -el` (encoding little-endian 16-bit, standar file Windows/Office) — langsung nongol flag kedua `LKS{utf16_str1ngs_d1_d0cx}`.

```bash
unzip -l laporan_insiden.docx && unzip -p laporan_insiden.docx word/comments.xml | grep -iE 'token|hapus' && strings -el laporan_insiden.docx | grep -iE 'utf16|LKS'
```

![Bongkar struktur ZIP, comments.xml, dan strings UTF-16LE pada docx](../screenshots/01_meta_docx_unzip_strings.png)

### Hasil / Flag yang Didapat
- Tag `Keywords`: `LKS{d0cx_m3t4d4t4_b0ngk4r}`
- Catatan comment: `token_lab=staging_lks_2026`
- Embedded UTF-16LE: `LKS{utf16_str1ngs_d1_d0cx}`

---

## Cheatsheet Command Kepake

```bash
file <nama_file>                                       # Cek tipe file asli, jangan percaya ekstensi doang
exiftool <nama_file>                                   # Dump semua metadata (EXIF, XMP, IPTC, Core XML)
exiftool -s -s -s -<Tag> <nama_file>                   # Ambil value mentah dari satu tag tertentu biar gampang di-pipe
unzip -p <file.docx> word/comments.xml | grep -iE ...  # Baca isi XML di dalam dokumen Office tanpa ekstrak manual
strings -el <nama_file> | grep -iE 'flag|ctf|LKS'      # Cari teks UTF-16LE (umum di file Windows & dokumen Office)
base64 -d <<< "<string_base64>"                        # Decode cepat kalau nemu value aneh berpola Base64
```

## Catatan Singkat

Selalu jalanin `exiftool` di detik pertama ketemu file gambar—banyak soal pemanasan LKS/CTF yang naruh clue atau flag langsung di tag `License`, `Comment`, `Artist`, atau `Owner Name`. Jangan lupa cek ulang pakai `strings` kalau tag-nya dicurigai nyelip di luar field EXIF standar.
