# Final Project Keamanan Jaringan Komputer Kelompok 6: Network Flow Watch

**Anggota Kelompok**
| Nama                   | NRP        |
| ---------------------- | ---------- |
| Az Zahra Fiddien Al Farabi  | 5027251021 |
| Muhamad Sabilil Haq    | 5027251041 |
| Nayarfa Syamahira Dyananta  | 5027251046 |
| Rheza Pramudita Adi Putra  | 5027251090 |
| Aura Syahzanani Al Mustofa  | 5027251123 |

## Infrastruktur

Dua VM Azure di region Australia East (Ubuntu Server 24.04 LTS), dalam satu virtual network `10.50.0.0/16`.

| VM | Ukuran | Disk | IP privat | Isi |
|---|---|---|---|---|
| VM-lab | B2as_v2 (2 vCPU, 8 GB) | 64 GB | 10.50.0.4 | Seluruh lab jaringan sebagai network namespace (zona office, DMZ, data, internet tiruan), router dan firewall antar-zona, NAT, serta sensor (Zeek, Suricata, pcap ring buffer, NetFlow) beserta pengirim log |
| VM-mgmt | B2als_v2 (2 vCPU, 4 GB) | 32 GB | 10.50.0.5 | Zona manajemen: penyimpanan log dan flow (Loki), engine baseline dan deteksi, threat intel, triage note, dashboard (Grafana) |

## Arsitektur

```
office 192.168.10.0/24 ─┐
dmz    172.16.10.0/24  ─┼─ router + firewall ── edge (NAT) ── internet 203.0.113.0/24
data   172.16.20.0/24  ─┘        │ mirror (nftables dup, ingress)
                                 ▼
                       sensor: Zeek · Suricata · pcap · NetFlow
                                 │
                                 ▼  (VM-mgmt)
                Loki ─► baseline & deteksi ─► threat intel ─► triage ─► Grafana
```

- Seluruh zona berjalan sebagai network namespace di VM-lab. Router menyalin setiap paket yang masuk ke antarmuka sensor (`sens0`), sehingga sensor melihat semua flow antar-zona tanpa ada paket yang tercatat dua kali.
- NAT berada setelah sensor, jadi sensor selalu melihat alamat internal.
- Flow dibandingkan dengan baseline per host. Perubahan memicu alert, setiap alert dicek ke threat intel dan diberi triage note, lalu ditampilkan di dashboard.

## Dokumentasi

| Dokumen | Isi |
|---|---|
| [docs/lab.md](docs/lab.md) | Topologi lab, DNS, menjalankan lab lewat systemd, uji fondasi, mencolok perangkat baru |
| [docs/firewall.md](docs/firewall.md) | Matriks zona, mode audit/enforce, cara memasang firewall router |
| [docs/respon.md](docs/respon.md) | Lingkaran perbaikan firewall: usul, setujui, uji, cabut, kedaluwarsa |
| [docs/pipeline.md](docs/pipeline.md) | Pengiriman log ke Loki, aturan waktu untuk konsumen log, urutan start Zeek dan Alloy |

## Struktur

| Folder | Isi |
|---|---|
| `lab/` | Topologi lab, firewall antar-zona, DNS |
| `sensor/` | Konfigurasi Zeek, Suricata, pcap ring buffer, NetFlow, pemantau kesehatan sensor |
| `pipeline/` | Pengiriman log (Grafana Alloy) dan penyimpanan (Loki) |
| `replay/` | Replay pcap dengan waktu digeser |
| `detect/` | Engine deteksi, baseline, detektor |
| `intel/`, `triage/` | Threat intel dan triage note |
| `response/` | Usulan dan penerapan perbaikan firewall dari alert |
| `dashboard/` | Dashboard Grafana |
| `policy/` | Security policy dan pemetaan zona |
| `scenarios/` | Trafik normal dan skenario serangan |
| `schema/` | Skema alert |
| `samples/` | Data contoh untuk pengujian |
| `tests/` | Pengujian |
| `tools/` | Utilitas |