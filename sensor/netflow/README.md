# Sensor NetFlow / nfdump (Jenis Data 4: Statistics)

## Pilihan Alat (Hasil Riset & Uji di VM-lab Ubuntu 24.04)

- **Kolektor & Analisis:** `nfdump` 1.7.3 (`nfcapd`, `nfdump`, `nfexpire`).
- **Exporter:** **`fprobe` 1.1** (NetFlow v5, membaca `sens0` -> kirim ke `127.0.0.1:2055` di namespace `sensor`).
  - `yaf` tidak tersedia di repo resmi Ubuntu 24.04.
  - `softflowd` 1.1.0 diuji lebih dulu, tetapi pada `libpcap 1.10.4 (TPACKET_V3)` Ubuntu 24.04 paket trafik rendah tertahan di kernel buffer hingga ~1 MB baru diproses (`Packets received: 37, processed: 0`; baru terekspor setelah burst 1,4 MB), termasuk saat buffer dikecilkan (`-B 8192`).
  - `fprobe` lolos uji trafik rendah (3 ping langsung terekspor sebagai 2 flow dalam <=15 detik) dengan RAM ~3,2 MB dan batas memori `-m 65536` (64 MB).

## Alur Data & Retensi

1. `netflow-exporter.service` (`fprobe`) membaca `sens0` di namespace `sensor` (`-d 15` idle, `-e 60` active) dan mengirim NetFlow v5 ke `127.0.0.1:2055`.
2. `netflow-collector.service` (`nfcapd`) menyimpan file mentah terkompresi LZ4 per **1 menit** di `/var/log/nfw/netflow/raw/` dengan auto-expire maks **2 GB atau 7 hari** (`nfexpire -s 2G -t 7d`, `-e`).
3. Setiap selesai rotasi 1 menit, `nfcapd -x` memanggil `ekspor-ringkasan.sh` (pakai `%%d/%%f` di systemd unit) untuk mengonversi file mentah via `nfdump -q -r <file> -o json` menjadi **JSONL** di `/var/log/nfw/netflow/summary.jsonl` (rotasi `logrotate` harian, simpan 7 hari).

## Format JSONL (`summary.jsonl`, untuk Loki `{job="netflow"}` & Grafana)

Satu baris JSON per flow (baku dari `nfdump -o json`), field utama:
- `first`, `last`, `received` - timestamp UTC (`YYYY-MM-DDTHH:MM:SS.mmm`)
- `proto` - nomor protokol IP (`1`=ICMP, `6`=TCP, `17`=UDP)
- `src4_addr`, `src_port` *(TCP/UDP)*, `dst4_addr`, `dst_port` *(TCP/UDP)*
- `in_packets`, `in_bytes` - jumlah paket dan byte

Contoh ada di `samples/netflow/summary.jsonl`.

## Contoh Tampilan Tabel (Seperti Slide Week 13)

```bash
nfdump -R /var/log/nfw/netflow/raw/ -o line
```
