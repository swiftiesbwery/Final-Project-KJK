# 3. Evaluasi alert

## Simulasi
60 percobaan SSH dengan user tidak valid `salah` dari laptop anggota kelompok. Semua ditolak.

## Alert
    ALERT lonjakan: <IP_PENGUJI> -> port 22, 23 koneksi

## Verifikasi
    sudo grep "salah" /var/log/auth.log | tail

Log mencatat `Invalid user salah` dari IP yang sama, sekitar 13:20 UTC (20:20 WIB).

## Kesimpulan
| | |
|---|---|
| Klasifikasi | True positive (simulasi) |
| MITRE ATT&CK | T1110 Brute Force |
| Login user `salah` | Ditolak |
| Respons | Pemblokiran IP belum dilakukan |
