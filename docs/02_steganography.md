# 02 — Steganography (`steghide`, `zsteg`, LSB, Unicode, Audio & EOF Data)

Bagian ini nyatet latihan nyari data tersembunyi tanpa pakai tools brute-force (sesuai aturan LKS: nggak pakai `stegseek` atau `stegcracker`). Teknik yang dicoba mulai dari EOF data, PNG `pngcheck`/`zsteg`, steganografi teks Unicode (homoglyph & spasi tak terlihat), LSB gambar, `steghide` pakai clue passphrase, sampai LSB audio `.wav`.

---

## Challenge 1: `MountainMan.jpg` (CTFlearn — MountainMan)

### Info Singkat File / Sumber
- **Nama file:** `labs/02_steganography/MountainMan.jpg` (124 KB)
- **Tipe:** JPEG image data, 684x1026
- **Sumber:** `ShundaZhang/CTF` (`CTFlearn/forensics/mountain_man/MountainMan.jpg`)

### Langkah Analisis

Awalnya gua coba `exiftool` sama `steghide info -p ""`, tapi dua-duanya kosong. Pas dicek akhir file pakai skrip Python pendek buat nyari semua kemunculan marker penutup JPEG (`FF D9`), ternyata ada **dua** offset `FF D9`: satu di byte `126425`, dan satu lagi di ujung file `126449`.

Artinya ada 22 byte nyelip di antara dua marker `FF D9` itu:
`889f8da7aeaab9a5b09ea9bea5bfbe94b9fba8a0feb6`

Byte pertamanya `0x88`. Kalau ini format `CTFlearn{`, berarti `0x88 ^ ord('C') = 0x88 ^ 0x43 = 0xcb`. Gua coba single-byte XOR pakai kunci `0xCB` ke seluruh 22 byte tadi—dan beneran langsung jadi teks flag yang kebaca jelas.

```bash
python3 -c "d=open('MountainMan.jpg','rb').read(); p=[i for i in range(len(d)-1) if d[i:i+2]==b'\xff\xd9']; print(p); raw=d[p[0]+2:-2]; print(bytes(b^0xcb for b in raw).decode())"
```

![Deteksi dua marker FFD9 dan decode XOR 0xCB pada MountainMan.jpg](../screenshots/02_stego_mountainman_eof.png)

### Hasil / Flag yang Didapat
`CTFlearn{Ubuntu_r0ck5}`

---

## Challenge 2: `smiling.png` (CTFlearn — Smiling ASCII)

### Info Singkat File / Sumber
- **Nama file:** `labs/02_steganography/smiling.png` (58 KB)
- **Tipe:** PNG image data, 383x300, RGBA
- **Sumber:** `ShundaZhang/CTF` (`CTFlearn/forensics/smiling_ascii/smiling.png`)

### Langkah Analisis

Pas gua cek `pngcheck smiling.png` dan `zsteg smiling.png`, langsung kelihatan ada `extradata` di belakang chunk `IEND` isinya string Base64:
`RGlkIHlvdSBrbm93IHRoYXQgcGl4ZWxzIGFyZSwgbGlrZSB0aGUgYXNjaWkgdGFibGUsIG51bWJlcmVkIGZyb20gMCB0byAyNTU/Cg==`

Pas di-decode, keluar petunjuk:
`Did you know that pixels are, like the ascii table, numbered from 0 to 255?`

```bash
pngcheck smiling.png && zsteg smiling.png | grep extradata
```

![Output pngcheck dan zsteg extradata pada smiling.png](../screenshots/02_stego_smiling_zsteg.png)

Berarti pesannya ditaruh langsung di nilai pixel. Gua cek nilai RGB(A) sepanjang kolom paling kiri (`x=0`, dari `y=0` ke bawah) karena pixel `(0,0)` nilainya `(255, 67, 67, 67)` — angka `67` di tabel ASCII itu huruf `C`. Pas dibaca 26 baris ke bawah sampai ketemu nilai `0`, flag-nya langsung kebaca utuh.

```bash
python3 -c "from PIL import Image; im=Image.open('smiling.png'); print(''.join(chr(im.getpixel((0,y))[1]) for y in range(26)))"
```

![Ekstrak ASCII dari kolom pixel x=0 smiling.png](../screenshots/02_stego_smiling_pixel.png)

### Hasil / Flag yang Didapat
`CTFlearn{ascii_pixel_flag}`

---

## Challenge 3: Root-Me — "Twitter Secret Messages" (Homoglyph & Unicode Spaces)

### Info Singkat File / Sumber
- **Challenge:** Root-Me (`Twitter Secret Messages`) — catatan pengalaman asli + skrip verifikasi lokal
- **Skrip demo:** `labs/02_steganography/check_unicode_stego.py`

### Langkah Analisis & Trial-and-Error Asli

Di halaman challenge, teks tweet `Choose a job you love...` kelihatan kayak quote biasa. Tapi pas di-dump byte-nya pakai `xxd`, ternyata nggak normal sama sekali: penuh karakter **homoglyph** kayak `ef bd 8f` (Fullwidth Latin Small Letter O, `U+FF4F`) dan `ce bf` (Greek Small Letter Omicron, `U+03BF`), plus spasi Unicode (`e2 80 ...`) yang nyelip di sela-sela kata dan ujung baris.

Selain ngecek di terminal pakai `xxd`, gua juga sempat lempar teks tweet-nya ke CyberChef (`To Hexdump`) biar lebih enak ngelihat posisi byte aneh sama spasi Unicode-nya secara visual—titik merah di kolom input sama byte `ef bd 8f` / `ce bf` / `e2 80` langsung kelihatan jelas di panel output.

![Inspeksi byte homoglyph dan spasi Unicode Root-Me di CyberChef To Hexdump](../screenshots/02_cyberchef_rootme.png)

**Masalah yang sempat bikin gagal:**
Percobaan pertama gua cuma copy-paste teks biasa dari browser. Pas semua bit-nya diekstrak, total panjangnya malah **118 bit** — nggak habis dibagi 8 (`118 mod 8 = 6`), jadi hasil decode-nya berantakan. Ternyata copy-paste biasa otomatis motong *trailing spaces* di ujung teks.

**Solusinya:**
Gua ambil ulang teks mentahnya langsung dari **Inspect Element HTML**, lalu jalankan *HTML Entity unescape* (`html.unescape`) biar semua spasi Unicode dan karakter tak terlihat nggak hilang. Begitu panjang stream bit-nya genap kelipatan 8, decode ASCII langsung keluar bersih: `grand central terminal`.

```bash
printf 'Ch\xef\xbd\x8f\xce\xbfse a j\xef\xbd\x8fb\xe2\x80\x82\xe2\x80\x83\n' | xxd && python3 check_unicode_stego.py
```

![Verifikasi byte homoglyph UTF-8 dan demo 118-bit trailing space terpotong](../screenshots/02_stego_rootme_unicode.png)

### Hasil / Flag yang Didapat
`grand central terminal`

---

## Challenge 4: Eksperimen Bikin & Bongkar Stego Sendiri (`lab_lsb.png` & `lab_steghide.jpg`)

Karena susah nyari soal publik ringan yang pas buat latihan `steghide` tanpa brute-force dan LSB standar `zsteg` sekaligus, gua sengaja bikin sendiri sampelnya dulu di WSL Kali terus gua bongkar ulang layaknya soal baru. Sekalian gua tes juga ide ngebungkus payload pakai **XOR + Base64** dulu sebelum ditanam pakai `steghide` biar nggak gampang kebaca langsung kalau file teksnya keekstrak.

### Info Singkat File / Sumber
- `labs/02_steganography/lab_lsb.png` (3.4 KB, PNG RGB 320x180)
- `labs/02_steganography/lab_steghide.jpg` (37 KB, JPEG 480x320)
- **Sumber:** Eksperimen bikin & bongkar sendiri di WSL Kali

### Langkah Analisis

1. **`lab_lsb.png` (LSB via `zsteg`):**
   Scan bit-plane pakai `zsteg`. Di `b1,rgb,lsb,xy`, string flag langsung kebaca utuh tanpa perlu nulis skrip ekstraksi manual.
2. **`lab_steghide.jpg` (`steghide` pakai clue metadata):**
   Cek `exiftool -Comment lab_steghide.jpg` dulu sebelum nebak password—ketemu clue `passphrase clue: kali_lks2026`. Tinggal ekstrak pakai `steghide extract -sf lab_steghide.jpg -p kali_lks2026`.

```bash
zsteg lab_lsb.png | grep lsb && exiftool -Comment lab_steghide.jpg && steghide extract -sf lab_steghide.jpg -p kali_lks2026
```

![Ekstraksi LSB dengan zsteg dan steghide dengan clue metadata](../screenshots/02_stego_lab_lsb_steghide.png)

Tambahan eksperimen: kalau payload-nya gua bungkus dulu pakai XOR kunci `0x5A` lalu Base64 (`FhEJISkuaT0yaz5pBSJqKAU4bG4FNm4jaSgn`) sebelum ditanam ke `steghide`, pas dibuka nanti nggak langsung berbentuk `LKS{...}` sebelum di-decode balik.

```bash
python3 -c "import base64; m=b'LKS{st3gh1d3_x0r_b64_l4y3r}'; e=base64.b64encode(bytes(b^0x5A for b in m)).decode(); print(e); print(bytes(b^0x5A for b in base64.b64decode(e)).decode())"
```

![Demo bungkus dan bongkar payload XOR 0x5A ditambah Base64](../screenshots/02_stego_xor_b64_wrap.png)

### Hasil / Flag yang Didapat
- `lab_lsb.png` → `LKS{lsb_zst3g_rbg_pl4n3_ok}`
- `lab_steghide.jpg` → `LKS{st3gh1d3_p4ssphr4s3_d4r1_m3t4d4t4}`
- Demo payload berlapis → `LKS{st3gh1d3_x0r_b64_l4y3r}`

---

## Challenge 5: Audio Stego Ringan (`lab_audio_stego.wav`)

### Info Singkat File / Sumber
- **Nama file:** `labs/02_steganography/lab_audio_stego.wav` (PCM 16-bit mono, 16 kHz, 2 detik)
- **Sumber:** Eksperimen mandiri lokal buat latihan baca LSB pada sample audio `.wav`

### Langkah Analisis

Mirip LSB gambar, file audio `.wav` tidak terkompresi (PCM) juga sering dipakai buat nyimpen bit pesan di bit paling kecil tiap sample amplitudonya. Gua cek formatnya dulu pakai `file` dan `soxi` (bagian dari `sox`), memastikan dia beneran `Signed Integer PCM` 16-bit mono 16000 Hz, terus gua ambil `sample & 1` pakai modul bawaan `wave` + `struct` di Python.

```bash
file lab_audio_stego.wav && soxi lab_audio_stego.wav && python3 -c "import wave,struct; ..."
```

![Inspeksi soxi dan ekstraksi LSB PCM dari lab_audio_stego.wav](../screenshots/02_stego_audio_wav.png)

### Hasil / Flag yang Didapat
`LKS{wav_lsb_aud10_st3g0_ok}`

---

## Cheatsheet Command Kepake

```bash
pngcheck <file.png>                              # Cek keutuhan chunk PNG & deteksi data sisa setelah IEND
zsteg <file.png>                                 # Scan otomatis extradata + LSB/MSB di berbagai channel PNG/BMP
xxd <teks_atau_file>                             # Bongkar byte UTF-8 asli buat deteksi homoglyph / zero-width space
steghide extract -sf <file.jpg> -p "<pass>"      # Ekstrak payload JPEG/BMP/WAV kalau clue passphrase udah ketemu
soxi <file.wav>                                  # Cek header audio (sample rate, channel, encoding PCM)
python3 -c "..."                                 # Cek EOF (FF D9), XOR byte, nilai pixel, atau LSB PCM WAV
```

## Catatan Singkat

Kalau ketemu teks yang kelihatan polos di browser atau gambar yang kelihatan biasa aja, jangan percaya tampilan visual—cek byte mentahnya pakai `xxd`, `zsteg`, atau `exiftool`. Khusus stego teks Unicode, selalu ambil dari source HTML supaya *trailing spaces* nggak kepotong pas copy-paste.
