# FlowWatch: Network Flow Watch (Week 13 & 14)

> Know who talks to whom, and when it changes.

Server Ubuntu 24.04 di Azure yang mencatat flow jaringan, membandingkannya dengan baseline, dan memberi alert.

## Alur
softflowd (sensor, eth0) -> NetFlow v9 -> nfcapd (kolektor) -> watch.py -> alert -> verifikasi di auth.log

## Isi repo
| Path | Isi |
|---|---|
| `watch.py` | Deteksi berbasis baseline |
| `systemd/` | Service sensor dan kolektor |
| `docs/` | Dokumentasi tiap tahap |
| `screenshots/` | Bukti pengerjaan |

## Status
- [x] Setup server
- [x] Pencatatan flow
- [x] Deteksi dan evaluasi alert
- [x] Vulnerability assessment
- [ ] Demo pemblokiran IP

Pengerjaan awal: 13 Desember 2026.
