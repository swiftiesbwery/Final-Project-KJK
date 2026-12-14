# Spike S1: lab namespace + mirror ke sensor

## Tujuan

Membuktikan fondasi desain **sebelum** tim membangun di atasnya: semua zona hidup di dalam satu VM, dan setiap paket yang lewat router disalin ke sensor dengan benar.

## Isi folder

- `lab-up.sh`: membuat namespace `office`, `dmz`, `data`, `rtr`, `edge`, `inet`, `sensor`, veth, alamat, NAT di `edge`, mematikan offload, dan mirror ingress `rtr` → `mon0` → `sens0`.
  - Opsi `TAP=nft|tc` (default `nft`) dan `OFFLOAD=off|on` (default `off`).
- `lab-test.sh`: tes T1–T5, keluarannya PASS/FAIL.
- `lab-down.sh`: menghapus semua namespace lab.

Ini prototipe uji, bukan lab final. Lab final memakai subnet, nama zona, dan antarmuka `sens0` yang sama.
`lab-up.sh` dan `lab-down.sh` menghapus semua namespace lab yang sedang berjalan.

## Cara menjalankan (Ubuntu 24.04, sebagai root)

```bash
sudo apt install -y tcpdump netcat-openbsd nftables ethtool
sudo ./lab-up.sh && sudo ./lab-test.sh; sudo ./lab-down.sh
```

## Tes

| Tes | Yang dibuktikan |
|---|---|
| T1 | Transfer 1 MB office→dmz tercatat di sensor **sekali** (dibandingkan juga dengan capture di sisi pengirim, untuk membedakan retransmisi asli dari salinan dobel) |
| T2 | Transfer data→internet: sensor melihat IP internal `172.16.20.10`, sisi internet melihat IP hasil NAT `203.0.113.1` |
| T3 | Router memblok dmz→office:22: koneksi gagal, tapi SYN-nya tetap terekam sensor, dengan 0 jawaban |
| T4 | Salinan paket bersih: 0 checksum salah, frame maksimal 1514 byte |
| T5 | MAC asli perangkat office terlihat di sensor (dasar deteksi New device) |

## Hasil di VM-lab Azure (13 Desember 2026, kernel `7.0.0-1020-azure`, `TAP=nft`, `OFFLOAD=off`)

```
PASS transfer selesai utuh
PASS T1 office->dmz terekam 1000000 byte unik; dobel di sensor=0, retransmisi pengirim=0
PASS T2 sensor lihat 172.16.20.10 (1000000 byte), internet lihat NAT 203.0.113.1
PASS T3 koneksi diblok, sensor tetap mencatat 2 SYN, 0 jawaban
PASS T4 checksum salah=0, frame terbesar=1514
PASS T5 MAC office 8e:bf:13:9d:24:a1 terlihat di sensor
selesai: 0 gagal
```

## Temuan dari uji sebelumnya (lingkungan Linux non-Azure)

- **`tc u32 mirred`** bekerja, tapi 2 dari 21 percobaan merekam segmen dobel, dan penyebabnya tidak berhasil direproduksi. **`nft dup`** lolos di semua percobaan, jadi dipilih sebagai metode utama.
- Dengan **offload menyala**: 284 paket checksum salah dan frame sampai 16.450 byte. Suricata dengan validasi checksum (`-k all`) tidak lagi mencatat status TCP pada flow tersebut. Dengan `-k none` statusnya kembali. Karena itu offload dimatikan.
- Di kernel tersebut, `dummy` interface dan classifier `tc matchall` tidak tersedia. Itu alasan skrip memakai veth ke namespace `sensor` dan `u32`. Desain ini tetap dipakai karena sensor jadi terisolasi di namespace sendiri.
