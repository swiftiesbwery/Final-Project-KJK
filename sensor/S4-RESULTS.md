# Hasil Spike S4: Uji Beban Gabungan Sensor (30 Menit)

## Lingkungan & Skenario Uji

- **VM-lab:** Azure Standard B2as_v2 (2 vCPU, 7,7 GiB RAM **tanpa swap**, 61 GiB SSD), Ubuntu 24.04.5 LTS.
- **Sensor aktif bersamaan di `sens0` (namespace `sensor`):**
  1. `zeek-sensor` (Zeek 8.0.12 — Sessions)
  2. `suricata-sensor` (Suricata 7.0.3 — Alerts & eve.json)
  3. `pcap-ring` (`tcpdump -C 100 -W 250` — Full packets, batas 25 GB)
  4. `netflow-exporter` (`fprobe` 1.1) + `netflow-collector` (`nfcapd` 1.7.3 — Statistics)
  5. `alloy` + `sensor-health.timer` (POL-07, tiap 1 menit di root namespace)
- **Beban uji (`sensor/s4-loadtest.sh`, 100% di dalam namespace lab):**
  - Aliran TCP `office (192.168.10.50)` -> `inet (203.0.113.66:18080)` sebesar ~2000 KB/s (~16 Mbps), membuka koneksi baru tiap 5 detik selama **30 menit (1800 detik)**.
  - Query DNS berkala 1 query/detik dari `office` ke `dmz (172.16.10.53:53)`.
- **Tanggal uji:** 15 Desember 2026, 04:04-04:34 UTC (11:04-11:34 WIB). Data mentah per menit tersimpan di `sensor/s4-metrics.csv`.

## Ringkasan Hasil (30 Sampel, 1 Sampel/Menit)

| Metrik | Hasil Puncak / Total | Batas Aman / Target | Status |
|---|---|---|---|
| RAM terpakai VM (`free -m used`) | **992 MB** (tersedia >= 6,88 GiB) | < 7,7 GiB (tanpa swap) | PASS |
| OOM Killer (`dmesg`) | **0 kejadian** | 0 | PASS |
| CPU Load (1-menit, 2 vCPU) | **0,50** | < 2,00 | PASS |
| Peak RAM `zeek-sensor` | **113,8 MB** | terkendali | PASS |
| Peak RAM `suricata-sensor` | **27,7 MB** | terkendali (memcap ~288 MB) | PASS |
| Peak RAM `netflow-collector` (`nfcapd`) | **7,9 MB** | terkendali | PASS |
| Peak RAM `netflow-exporter` (`fprobe`) | **3,8 MB** | < 64 MB (`-m 65536`) | PASS |
| Capture loss Zeek (`capture_loss.log`) | **0,000%** (terukur pada **69.837 TCP ACKs**) | <= 1% (POL-07) | PASS |
| Packet drop Suricata (`eve.json` stats) | **0 / 1.372.497 paket (0,000%)** | <= 1% (POL-07) | PASS |
| Pertumbuhan pcap ring buffer | **41 file (3,8 GB)** | <= 25 GB (`-C 100 -W 250`) | PASS |
| Pemakaian disk `/` | **7,2% -> 13,2%** (puncak `df` 14%) | <= 80% (POL-07) | PASS |
| Pemeriksaan akhir POL-07 (`sensor_health.py`) | **`ok: true`** | `ok: true` | PASS |

## Catatan Observasi

- `MemoryCurrent` systemd pada `pcap-ring` meningkat hingga ~3,98 GB seiring penulisan 3,8 GB file pcap ke disk. Angka tersebut merupakan **page cache** kernel Linux (bukan kebocoran memori proses), terbukti dari `mem_avail_mb` di `free -m` yang tetap stabil di ~6,89 GiB sepanjang uji 30 menit.
- Keempat jenis data sensor Week 13 berjalan bersamaan di VM B2as_v2 (8 GB tanpa swap) dengan headroom RAM > 6,8 GiB dan CPU load <= 0,50.

