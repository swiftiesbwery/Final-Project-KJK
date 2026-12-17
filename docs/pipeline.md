# Pipeline log (VM-lab → VM-mgmt)

```
sens0 ─► Zeek ─► /var/log/zeek/current/*.log ─┐
                  /var/log/nfw/respon.jsonl ──┼─► Grafana Alloy ─► Loki (10.50.0.5:3100) ─► engine, triage, Grafana
```

| Sumber | Label Loki |
|---|---|
| Log Zeek (`conn`, `dns`, `http`, `ssl`, …) | `job="zeek"`, `log="<nama file>"` |
| Jejak lingkaran perbaikan | `job="nfw-respon"` |
| Alert kesehatan sensor POL-07 (`/var/log/nfw/health-alerts.jsonl`) | `job="nfw-health"` |

Log `telemetry`, `loaded_scripts`, dan `packet_filter` dibuang karena tidak berguna untuk deteksi. Loki hanya menerima koneksi dari VM-lab (dibatasi nftables di VM-mgmt, lihat `pipeline/mgmt-firewall.nft`).

## Aturan waktu untuk konsumen log

Timestamp yang disimpan Loki adalah **waktu baris itu dikirim**, bukan waktu kejadian. Kedua waktu itu bisa berbeda beberapa detik, dan pada `conn.log` bisa berbeda beberapa menit, karena baris baru ditulis setelah koneksi selesai.

- Pakai field `ts` dari isi log Zeek sebagai waktu kejadian.
- Untuk waktu selesai koneksi, pakai `ts + duration`.
- Saat mengambil data dari Loki, perlebar jendela query beberapa menit supaya baris yang terlambat tetap ikut terambil.

## Urutan start Zeek dan Alloy

Alloy mengingat posisi baca **per path file**. Kalau Zeek merotasi atau memindahkan log saat Alloy sedang mati, misalnya ketika VM reboot, Alloy bisa melanjutkan dari posisi yang salah. Akibatnya muncul baris JSON terpotong di Loki (`JSONParserErr`).

Perbaikannya: Zeek baru dijalankan setelah Alloy siap.

- `sensor/zeek/tunggu-alloy.sh` menunggu `http://127.0.0.1:12345/-/ready` paling lama 60 detik, lalu tetap keluar dengan kode 0 supaya sensor tidak ikut mati kalau Alloy bermasalah.
- Drop-in `zeek-sensor.service.d/tunggu-alloy.conf` menambahkan `After=alloy.service` dan menjalankan skrip itu di `ExecStartPre`.

Hasil uji setelah perbaikan: dua rangkaian uji restart (masing-masing 5 kali), 0 baris terpotong.

Catatan lain: Zeek butuh sekitar 3 detik setelah start sebelum mulai mencatat. Trafik uji yang dikirim tepat setelah sensor menyala bisa tidak tercatat.

## Mengecek pipeline

```bash
systemctl is-active alloy zeek-sensor
curl -s http://127.0.0.1:12345/-/ready          # di VM-lab
```

Di Grafana → Explore → datasource Loki:

```
{job="zeek", log="conn"} | json
{job="zeek"} | json | __error__!=""             # mencari baris yang gagal di-parse
```

## Letak file

| Di repo | Di VM |
|---|---|
| `pipeline/alloy-config.alloy` | VM-lab `/etc/alloy/config.alloy` |
| `sensor/zeek/zeek-sensor.service`, `simpan-sisa-log.sh`, `tunggu-alloy.sh` | VM-lab `/etc/systemd/system/`, `/opt/nfw/sensor/zeek/` |
| `pipeline/loki-config.yml`, `mgmt-firewall.nft` | VM-mgmt |

## Runner deteksi (VM-mgmt)

`detect/runner.py` (Aura) dijalankan sebagai service `nfw-runner` di VM-mgmt dengan user sistem `nfw`:
Loki `{job="zeek"}` dan `{job="nfw-health"}` → engine POL-01..07 → TI + triage (Arfa) → Loki `{job="nfw-alert", source="engine"}`.

| Hal | Nilai |
|---|---|
| Kode | `/opt/nfw` (clone branch `dev`, hanya-baca bagi service) |
| Unit | `pipeline/nfw-runner.service` → `/etc/systemd/system/` |
| State (cooldown, POL-04, antrean kirim) | `/opt/nfw/detect/state/` |
| Cache feed TI | `/opt/nfw/intel/.cache/` |
| Polling | setiap 30 detik |

Alert disimpan di Loki dengan **waktu kejadian** (`ts`), bukan waktu dikirim. Query alert harus memakai rentang yang cukup lebar.

Memperbarui kode:

    sudo git -C /opt/nfw pull --ff-only
    sudo /opt/nfw/.venv/bin/pip install -q -r /opt/nfw/requirements.txt
    sudo systemctl restart nfw-runner

Jangan menjalankan `python -m detect.runner` secara manual selama service ini aktif, karena setiap alert akan terkirim dua kali.

Uji pertama (16 Des 2026): koneksi office → database pukul 17:44:35 UTC menghasilkan alert POL-05 di Loki 19 detik kemudian,
lengkap dengan TI dan triage; `tools/validate_alerts.py --final` menyatakan semua alert sah.
