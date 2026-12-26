# 06 — Windows Registry Artifact Analysis (`hivexsh`, `regripper` & `.reg`)

Di forensik Windows, Registry itu ibarat catatan pusat soal sistem dan kebiasaan user. Bahkan setelah malware dihapus atau browser ditutup, jejak *persistence*, hostname, timezone, IP DHCP, sampai riwayat aplikasi yang pernah dijalankan sering masih ketinggalan di hive Registry.

---

## Challenge 1: Analisis Binary Hive Asli (`SYSTEM`)

### Info Singkat File / Sumber
- **Nama file:** `labs/06_registry_analysis/SYSTEM` (7.3 MB)
- **Tipe:** MS Windows registry file, NT/2000 or above (binary hive asli)
- **Sumber:** `williballenthin/python-registry` (`testing/reg_samples/new_log_1/SYSTEM`)

### Langkah Analisis

Pertama gua cek dulu tipe file aslinya pakai `file`, lalu buka struktur root hive pakai `hivexsh`. Kelihatan key standar `SYSTEM` seperti `ControlSet001`, `MountedDevices`, dan `Select`. Buat nyoba ambil satu value langsung tanpa GUI, gua tes `hivexget` ke `ComputerName`—langsung keluar `HOME`.

```bash
file SYSTEM && printf 'ls\nquit\n' | hivexsh SYSTEM && hivexget SYSTEM '\ControlSet001\Control\ComputerName\ComputerName' ComputerName
```

![Inspeksi struktur root binary hive SYSTEM pakai hivexsh dan hivexget](../screenshots/06_reg_hivex_system.png)

Biar lebih cepat daripada navigasi manual per key, gua lempar file `SYSTEM` ke `regripper` dengan plugin bawaan:
- Plugin `compname` langsung nampilin `ComputerName = HOME` dan `TCP/IP Hostname = home`.
- Plugin `timezone` nunjukin zona waktu mesin (`Russian Standard Time`, offset `-240` menit / `-4 jam`) lengkap dengan `LastWrite Time` `2015-08-30 11:52:11Z`.

```bash
regripper -r SYSTEM -p compname && regripper -r SYSTEM -p timezone
```

![Hasil plugin regripper compname dan timezone pada hive SYSTEM](../screenshots/06_reg_rip_compname_tz.png)

Lanjut gua cek plugin `nic2` untuk melihat jejak jaringan. Ketahuan mesin ini pernah dapat lease DHCP `10.0.2.15` dari server `10.0.2.2` (IP khas VirtualBox NAT) pada `2015-08-30 16:18:08Z`.

```bash
regripper -r SYSTEM -p nic2 | head -n 26 && regripper -r SYSTEM -p source_os
```

![Hasil plugin regripper nic2 menunjukkan konfigurasi DHCP](../screenshots/06_reg_rip_nic2.png)

### Hasil / Temuan Utama
- Hostname / ComputerName: `HOME` / `home`
- TimeZone: `Russian Standard Time` (LastWrite `2015-08-30 11:52:11Z`)
- Network (DHCP): IP `10.0.2.15`, Gateway/DHCP Server `10.0.2.2`

---

## Challenge 2: Artefak User & Persistence (`ntuser_software_sim.reg`)

### Info Singkat File / Sumber
- **Nama file:** `labs/06_registry_analysis/ntuser_software_sim.reg` + `parse_reg_artifacts.py`
- **Sumber:** Simulasi export `NTUSER.DAT` / `SOFTWARE` lokal untuk latihan baca key *persistence* dan `UserAssist`

### Langkah Analisis

Hive `SYSTEM` tadi isinya konfigurasi mesin. Kalau di investigasi nyata, gua juga biasanya ngecek `NTUSER.DAT` dan `SOFTWARE` buat nyari tahu apa yang jalan otomatis pas user login (*persistence*) dan aplikasi apa saja yang pernah dibuka.

Di simulasi `ntuser_software_sim.reg` ini gua parsing beberapa key prioritas pakai Python:
1. **`CurrentVersion`** (`SOFTWARE\Microsoft\Windows NT\CurrentVersion`): info OS (`Windows 10 Pro 22H2`, build `19045`, owner `shiki_lab`).
2. **`Run` & `RunOnce`**: ketemu entri mencurigakan `UpdaterSvc` yang manggil `AppData\Local\Temp\svc_upd.exe --silent`, plus `CleanupTask` di `RunOnce` yang jalanin PowerShell `-enc` (`TEtTe3IzdjFfcnVuX3AxcmMxc3QzbmNlfQ==` → `LKS{r3v1_run_p1rc1st3nce}`).
3. **`TypedPaths`**: pernah ngakses `\\185.220.101.45\drop`.
4. **`UserAssist`**: Windows nyimpen nama executable di `UserAssist` dalam encoding **ROT13**. Setelah di-decode, ketahuan `svc_upd.exe` pernah dijalankan 3 kali (`run_count=3`).

```bash
python3 parse_reg_artifacts.py && echo 'TEtTe3IzdjFfcnVuX3AxcmMxc3QzbmNlfQ==' | base64 -d; echo
```

![Parsing key Run, RunOnce, TypedPaths, OS info, dan decode ROT13 UserAssist](../screenshots/06_reg_ntuser_sim.png)

### Hasil / Temuan Utama
- Persistence mencurigakan: `UpdaterSvc` (`AppData\Local\Temp\svc_upd.exe --silent`) dan `RunOnce` `CleanupTask`
- Payload `-enc`: `LKS{r3v1_run_p1rc1st3nce}`
- `UserAssist` ROT13: `C:\Users\shiki_lab\AppData\Local\Temp\svc_upd.exe` (`run_count=3`)

---

## Cheatsheet Command Kepake

```bash
hivexsh <hive_file>                                       # Jelajah isi binary registry hive interaktif (ls, cd, quit)
hivexget <hive_file> '<path_key>' <value>                 # Ambil satu value langsung dari hive Windows
regripper -l                                              # Lihat semua daftar plugin RegRipper yang tersedia
regripper -r SYSTEM -p compname                           # Cek ComputerName & Hostname dari hive SYSTEM
regripper -r SYSTEM -p timezone                           # Cek TimeZone mesin & LastWrite timestamp
regripper -r SYSTEM -p nic2                               # Cek histori IP DHCP & gateway adapter jaringan
```

## Catatan Singkat

Kalau dapet binary hive asli (`SYSTEM`, `SOFTWARE`, `NTUSER.DAT`), langsung lempar ke `regripper` atau `hivexsh` biar hemat waktu. Dan kalau nemu key `UserAssist` berisi teks aneh kayak `P:\Hfref\...`, ingat itu cuma **ROT13** dari `C:\Users\...`.
