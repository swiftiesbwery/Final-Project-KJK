# Skenario kartu (Orang 5)

Semua skrip dijalankan di **VM-lab** dengan `sudo`, hanya dari namespace lab dan hanya ke IP lab
(pengaman di `lib.sh`). Setiap tes menulis baris start/end ke `/var/log/nfw-scenarios/runs.jsonl`
("kunci jawaban" untuk `tests/harness.py`).

| Skrip | Kartu / POL | Perintah demo | Durasi |
|---|---|---|---|
| `beaconing.sh` | Beaconing / POL-02 | `sudo scenarios/beaconing.sh --host office` | +-2 mnt |
| `night_upload.sh` | Night upload / POL-01 | `sudo scenarios/night_upload.sh --host office2` | < 1 mnt |
| `dns_smuggling.sh` | DNS smuggling / POL-03 | `sudo scenarios/dns_smuggling.sh --host office` | +-1 mnt |
| `new_device.sh` | New device / POL-04 | `sudo scenarios/new_device.sh` | detik |
| `pol05_forbidden.sh` | Alur terlarang / POL-05 | `sudo scenarios/pol05_forbidden.sh all` | +-15 dtk |

Aturan pemakaian:
- Kabari grup sebelum menjalankan (lab dipakai bersama).
- Jalankan **satu per satu**, jangan bersamaan, supaya alert tidak tertukar.
- Cooldown engine 10 menit per (policy + src + dst): untuk mengulang kartu yang sama, pakai
  `--host` lain (office/office2/office3) atau tunggu > 10 menit.
- Jangan dijalankan saat Aura sedang mengumpulkan data baseline.

## Harness

    # alert tiruan (sebelum engine jadi), untuk menguji logika harness:
    python3 tests/harness.py --runs /var/log/nfw-scenarios/runs.jsonl --mock-alerts /tmp/mock.jsonl
    python3 tests/harness.py --runs /var/log/nfw-scenarios/runs.jsonl --alerts /tmp/mock.jsonl --out /tmp/hasil.md

    # alert asli (setelah engine jalan): ekspor {job="nfw-alert"} dari Loki ke alerts.jsonl, lalu
    python3 tests/harness.py --alerts alerts.jsonl --since 2026-12-16T09:00:00Z --out hasil.md

Hasil: matriks TP/FN/FP/TN per POL, waktu deteksi, daftar tes, hasil lookalike generator (FP/TN),
dan cek triage (`validate_alerts.py --final`). Exit code 1 kalau ada FN, FP, atau alert tanpa triage.
