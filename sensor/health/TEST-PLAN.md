# Rencana Uji POL-07 dalam Kondisi Gagal (Fase 4)

Dokumen ini menjadi panduan eksekusi uji gagal pemantau kesehatan sensor (`POL-07`) pada **Fase 4**, setelah seluruh pipeline tersambung end-to-end (Alloy `job="nfw-health"` -> runner Aura -> TI & triage Arfa -> Loki `job="nfw-alert"` -> dashboard Grafana).

## Prasyarat & Aturan Keselamatan

1. **Umumkan di grup** sebelum memulai (karena sensor akan dimatikan sebentar selama ~90 detik per skenario).
2. Pastikan tidak ada uji kartu serangan atau harness Azza yang sedang berjalan bersamaan.
3. Jalankan pengecekan awal di VM-lab dan pastikan tidak ada baris `TERTINGGAL`:

        sudo /opt/nfw/lab/cek-namespace.sh
        sudo python3 /opt/nfw/sensor/health/sensor_health.py

   Target awal: `ok: true` dan semua 5 sensor berada di namespace `sensor`.

---

## Skenario Uji

### Skenario 1: Suricata dimatikan (`suricata-sensor` down)
- **Tujuan:** membuktikan POL-07 mendeteksi sensor mati, mengirim alert ke `job="nfw-health"`, diperkaya triage note, dan tampil di dashboard Grafana.
- **Langkah di VM-lab:**

        sudo systemctl stop suricata-sensor
        sleep 75
        tail -n 2 /var/log/nfw/health-alerts.jsonl
        sudo systemctl start suricata-sensor
        sleep 5
        sudo python3 /opt/nfw/sensor/health/sensor_health.py

- **Bukti PASS:**
  1. Muncul baris baru di `/var/log/nfw/health-alerts.jsonl` dengan `policy_id: "POL-07"`, `severity: "critical"`, `metrics.component: "suricata-sensor"`, `metrics.reason: "service_down"`.
  2. Alert muncul di Loki `{job="nfw-health"}`, lalu diproses runner dan muncul di `{job="nfw-alert", source="engine"}` dengan field `triage` terisi (panel "Alert Tanpa Triage" tetap 0).
  3. Setelah `start`, pemeriksaan kembali `ok: true`.

### Skenario 2: Zeek dimatikan (`zeek-sensor` down)
- **Tujuan:** membuktikan syarat "Mematikan Zeek atau Suricata memicu alert POL-07" (`05-ROLES.md`) untuk sensor utama Zeek.
- **Langkah di VM-lab:**

        sudo systemctl stop zeek-sensor
        sleep 75
        tail -n 2 /var/log/nfw/health-alerts.jsonl
        sudo systemctl start zeek-sensor
        sleep 5
        sudo python3 /opt/nfw/sensor/health/sensor_health.py

- **Bukti PASS:**
  1. Alert POL-07 muncul dengan `metrics.component: "zeek-sensor"` dan `metrics.reason: "service_down"`.
  2. Alert mengalir sampai `{job="nfw-alert", source="engine"}` lengkap dengan triage note dan tampil di dashboard.
  3. Setelah `start`, `zeek-sensor` kembali `active` dan `ok: true`.
  4. **Bukti kompensasi celah buta:** `pcap-ring` tetap aktif selama Zeek mati (paket tetap terekam).

### Skenario 3: Ambang capture loss, disk penuh, dan salah namespace (uji terkendali tanpa merusak lab)
- **Tujuan:** memverifikasi deteksi `capture_loss > 1%`, `suricata drops > 1%`, `disk > 80%`, dan pembacaan `policy/policy.yaml` tanpa memenuhi disk sungguhan atau merusak lab.
- **Langkah:**

        python3 -m unittest tests/test_sensor_health.py -v
        python3 tools/validate_alerts.py samples/health/pol07-sample.jsonl

- **Bukti PASS:** 5/5 unit test lolos dan seluruh sampel alert POL-07 lolos validator kontrak `schema/alert.schema.json`.

### Skenario 4: Deteksi pipeline/log berhenti masuk (`alloy` / `log_gap`)
- **Tujuan:** memverifikasi jalur deteksi gangguan pipeline pengiriman log ke Loki (`max_log_gap: 5m`).
- **Catatan:** Insiden nyata `Service pipeline alloy tidak aktif (state=deactivating)` sudah terbukti tertangkap otomatis pada `2026-12-16T16:42:31Z`. Bila disetujui grup di Fase 4, dapat diulang dengan `sudo systemctl stop alloy` selama 75 detik lalu `sudo systemctl start alloy` (alert `component: "alloy"` muncul dalam <=1 menit tanpa harus memutus log selama 5 menit penuh).

---

## Pemeriksaan Pemulihan Akhir (Wajib Setelah Uji Selesai)

    systemctl is-active zeek-sensor suricata-sensor pcap-ring netflow-collector netflow-exporter alloy sensor-health.timer
    sudo /opt/nfw/lab/cek-namespace.sh
    sudo python3 /opt/nfw/sensor/health/sensor_health.py

Uji dinyatakan **selesai & aman** bila:
1. Semua 7 unit di atas berstatus `active`.
2. `cek-namespace.sh` tidak menampilkan satu pun baris `TERTINGGAL`.
3. `sensor_health.py` mengembalikan `ok: true`.
4. Simpan screenshot dashboard alert + triage note dan potongan JSONL sebagai bukti laporan.

