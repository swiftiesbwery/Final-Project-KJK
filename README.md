# Laporan Akhir Final Project Keamanan Jaringan Komputer — Network Flow Watch

Kelompok 6 · Ide 7 · Desember 2026 · [ISI: nama dosen, kelas]
Repo: `github.com/swiftiesbwery/Final-Project-KJK`

## 1. Anggota dan pembagian tugas

| Nama | NRP | Bagian |
|---|---|---|
| Muhamad Sabilil Haq (koordinator) | 5027251041 | Lab namespace dan mirroring, firewall zona, POL-04/05, `nfw-respon`, pipeline Alloy/Loki, runner sebagai service |
| Rheza Pramudita Adi Putra | 5027251090 | Sensor: Suricata, pcap ring, NetFlow, POL-07, replay pcap, uji beban |
| Aura Syahzanani Al Mustofa | 5027251123 | Engine deteksi, baseline, POL-01/02/03, allowlist, skor risiko, runner; pemilik repo |
| Nayarfa Syamahira Dyananta | 5027251046 | Threat intel dan POL-06, triage note, dashboard Grafana |
| Az Zahra Fiddien Al Farabi | 5027251021 | Policy dan matriks zona, generator trafik normal, skrip kartu serangan, harness pengujian |

**Struktur Repository**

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

## 2. Arsitektur

### 2.1 Infrastruktur Azure

Dua VM Ubuntu Server 24.04 di region Australia East, dalam satu virtual network `10.50.0.0/16`. Dari internet hanya SSH (login kunci)
yang terbuka. Grafana dan Loki tidak dibuka ke internet; Grafana diakses lewat SSH tunnel, dan port Loki dibatasi nftables hanya untuk kedua VM.

| VM | Ukuran | IP privat | Peran |
|---|---|---|---|
| VM-lab | B2as_v2 (2 vCPU, 8 GB) | 10.50.0.4 | Lab jaringan (network namespace), router + firewall zona, NAT, sensor, Alloy |
| VM-mgmt | B2als_v2 (2 vCPU, 4 GB) | 10.50.0.5 | Zona manajemen: Loki, runner deteksi (engine + threat intel + triage), Grafana |

### 2.2 Topologi lab

![Topologi lab](img/topologi-lab.png)

| Host (namespace) | Zona | IP | Layanan |
|---|---|---|---|
| office, office2, office3 | office | 192.168.10.50 / .51 / .52 | klien kantor |
| dmz | dmz | 172.16.10.10 | web nginx |
| dns | dmz | 172.16.10.53 | resolver Unbound |
| data | data | 172.16.20.10 | PostgreSQL |
| inet | internet | 203.0.113.66 | server penyerang (web + DNS `*.evil.test`) |
| ext | internet | 203.0.113.80 | internet sah (`www.test`, `update.test`, `backup.test`, CDN) |

**Mengapa seluruh lab di satu VM dan mirroring dibuat di kernel.** Pada jaringan fisik, salinan trafik untuk sensor biasanya diambil dari
port SPAN switch atau TAP. Azure punya Virtual Network TAP, tetapi fitur ini masih pratinjau, hanya tersedia di wilayah tertentu, dan hanya
menyalin trafik yang lewat NIC VM. Trafik antar-namespace di dalam satu VM tidak pernah lewat NIC, sehingga tidak akan tersalin. Karena itu
salinan paket dibuat langsung di router lab dengan nftables (`dup to "mon0"`) dan diteruskan ke antarmuka sensor `sens0`.

![SS-1: lab berjalan](img/ss-1-lab-berjalan.png)
*SS-1: 11 namespace lab dan semua service lab, sensor, dan Alloy berstatus active.*

![SS-2: mirroring](img/ss-2-mirror.png)
*SS-2: setiap port router punya hook `ingress` yang menyalin paket ke `mon0`, jadi salinan dibuat sebelum firewall. `sens0` di namespace sensor sudah menerima 3,66 juta paket.*

### 2.3 Alur data

```
generator trafik normal + skrip kartu serangan (VM-lab)
      │
router rtr ── salinan ingress (nft dup, sebelum firewall) ──► sens0 (namespace sensor)
      │                                                        ├─ Zeek → log flow JSON
      ▼                                                        ├─ Suricata, pcap ring, NetFlow
firewall zona (audit/enforce)                                  └─ sensor_health (POL-07)
                                                                     │ Grafana Alloy
                                                                     ▼
                                                   Loki di VM-mgmt (zeek, nfw-health, nfw-respon)
                                                                     │ dibaca tiap 30 dtk (15 menit ke belakang)
                                                                     ▼
                                              nfw-runner: engine POL-01..07 → threat intel → triage
                                                                     │
                                                                     ▼
                                                   Loki {job="nfw-alert"} → dashboard Grafana
```

![SS-3: Loki](img/ss-3-loki.png)
*SS-3: isi Loki 24 jam terakhir per jalur: log flow Zeek, alert, jejak respon, dan alert kesehatan sensor.*

### 2.4 Keputusan desain

| Keputusan | Alasan |
|---|---|
| Salinan paket diambil di ingress router, sebelum firewall | setiap paket tercatat tepat sekali, dan percobaan yang diblok firewall tetap menjadi bukti |
| NAT di namespace `edge`, setelah router | sensor selalu melihat IP internal asli |
| MAC host lab tetap | POL-04 mengenali perangkat dari MAC + zona; MAC acak membuat semua host terlihat "baru" tiap lab dibangun ulang |
| DNS dipusatkan di resolver DMZ | DNS langsung ke internet dilarang matriks zona, sehingga query mencurigakan pasti lewat titik yang terpantau |
| `policy/zones.yaml` dipakai bersama oleh firewall dan detektor POL-05 | firewall dan detektor tidak mungkin berbeda aturan |
| Waktu kejadian diambil dari `ts` Zeek, bukan waktu masuk Loki | waktu masuk Loki bisa terlambat detik sampai menit |
| Deteksi di VM-mgmt | VM-lab fokus ke lab dan sensor; analisis ada di zona manajemen |

## 3. Implementasi

### 3.1 Lab dan firewall zona

Delapan host dalam 4 zona berjalan sebagai network namespace, dikelola `nfw-lab.service` beserta 13 service di dalamnya. Firewall di router
dibangkitkan dari `policy/zones.yaml` (13 alur yang diizinkan). Mode `audit` hanya menghitung pelanggaran; mode `enforce` membuangnya.
`lab-test.sh` menguji 5 hal: transfer tercatat sekali, IP internal terlihat walau ada NAT, paket yang diblok tetap terekam, tidak ada checksum
salah, dan MAC asli terlihat. File: `lab/`, `docs/lab.md`, `docs/firewall.md`.

### 3.2 Sensor

- **Zeek**: mencatat setiap flow sebagai JSON, termasuk MAC pengirim untuk POL-04. Log dirotasi per jam dan disimpan 7 hari.
- **Suricata**: 7 rule lab, misalnya SSH brute force dan alur data→internet. Hasilnya belum dikorelasikan ke triage (bab 6).
- **pcap ring**: `tcpdump` 250 × 100 MB, paket penuh untuk bukti dan replay.
- **NetFlow**: `fprobe` → `nfcapd`, ringkasan statistik per menit.
- **Uji beban**: 30 menit pada ±16 Mbps, RAM puncak 992 MB, capture loss Zeek 0%, drop Suricata 0 dari 1,37 juta paket.

### 3.3 Pipeline

Grafana Alloy membaca log Zeek, jejak respon, dan alert kesehatan sensor, lalu mengirimnya ke Loki di VM-mgmt lewat jaringan privat.
Loki menyimpan 30 hari. Sebelum pengujian sistem, pipeline sudah diuji untuk rotasi log, restart Zeek, dan reboot tanpa baris hilang.
File: `pipeline/`, `docs/pipeline.md`.

### 3.4 Policy

`policy/policy.yaml` berisi ambang POL-01..07, aturan anti-banjir (agregasi 5 menit, cooldown 10 menit per policy + sumber + tujuan), dan
allowlist yang setiap entrinya wajib punya alasan. `policy/zones.yaml` berisi pemetaan subnet ke zona, bobot sensitivitas zona, dan matriks alur.
`policy/devices.yaml` berisi daftar perangkat sah untuk POL-04.

### 3.5 Engine deteksi (POL-01/02/03), (POL-04/05)

| Policy | Kartu | Cara deteksi | Ambang |
|---|---|---|---|
| POL-01 | night upload | byte keluar host per 10 menit dibanding baseline p95 host 7 hari; severity high pada 22:00–05:00 WIB | > 50 MB dan > 10× p95 |
| POL-02 | beaconing | koneksi berulang ke tujuan yang sama dalam 15 menit dengan interval teratur | ≥ 10 koneksi, koefisien variasi interval ≤ 0,15 |
| POL-03 | DNS smuggling | label subdomain panjang berentropi tinggi per host dan domain, per 5 menit | label ≥ 40 karakter, entropi ≥ 3,5, plus > 100 query atau TXT > 50% |
| POL-04 | perangkat baru | pasangan MAC + zona yang tidak ada di `devices.yaml` | — |
| POL-05 | (tambahan) | alur antar-zona di luar matriks; tersambung = high, ditolak = medium | — |

Skor risiko = komponen anomali + sensitivitas zona tertinggi × 10. Runner (`detect/runner`) berjalan sebagai service `nfw-runner`
di VM-mgmt. Setiap 30 detik runner membaca log 15 menit terakhir dari Loki, menjalankan semua detektor, memberi threat intel dan
triage, lalu menulis alert ke Loki.

![SS-8: runner](img/ss-8-runner.png)
*SS-8: `nfw-runner` aktif di VM-mgmt, memakai commit ce37e73 yang sudah memuat perbaikan bab 5.*

### 3.6 Threat intel dan triage

- **POL-06**: flow, query DNS, dan SNI TLS dicocokkan dengan feed lokal lab (203.0.113.66, `evil.test`) dan Feodo Tracker (cache 6 jam).
  Setiap alert juga diperkaya field `ti`.
- **Triage note**: 4 langkah, yaitu ringkasan alert, sesi Zeek yang cocok, log host yang perlu dicek, dan keputusan (TP / perlu dicek / FP)
  dengan prioritas P1–P4 serta tindakan yang disarankan. Validator menolak alert tanpa triage.

### 3.7 Kesehatan sensor POL-07

`sensor_health` berjalan tiap menit dan memeriksa service sensor, jeda log Zeek, capture loss, drop Suricata, dan disk. Alertnya masuk ke Loki
lalu diberi threat intel dan triage oleh runner, sama seperti alert lain.

### 3.8 Dashboard

Grafana di VM-mgmt dengan 14 panel: jumlah flow dan alert, **alert tanpa triage (wajib 0)**, who talks to whom, top talkers, tabel alert
lengkap dengan TI dan triage, laju log Zeek untuk POL-07, jejak respon, top DNS, dan top TLS SNI.

### 3.9 Generator, kartu serangan, dan harness

- **Generator** (`nfw-generator.service`) membuat aktivitas kantor wajar terus-menerus, ditambah aktivitas sah yang sengaja mirip serangan:
  backup 80 MB pukul 01:30 WIB (mirip POL-01), health check tiap 30 detik dari office3 (mirip POL-02), dan nama CDN acak (mirip POL-03).
- **Kartu serangan**: `beaconing.sh`, `dns_smuggling.sh`, `night_upload.sh`, `new_device.sh`, `pol05_forbidden.sh`. Setiap tes mencatat
  waktu mulai dan selesai sebagai kunci jawaban.
- **Harness** mencocokkan kunci jawaban dengan alert dan menghitung TP, FN, FP, TN, serta waktu deteksi.

### 3.10 Lingkaran respon

`nfw-respon`: alert yang sudah ditriage → **usul** tindakan paling sempit → **setujui** (operator, dengan nama dan durasi) → terpasang →
**uji** → **cabut** atau kedaluwarsa otomatis. Semua perubahan status tercatat di Loki.

| Policy | Tindakan | Tempat |
|---|---|---|
| POL-01/02/06 | blokir IP luar | nftables di `rtr` |
| POL-05 | blokir alur tertentu | nftables di `rtr` |
| POL-03 | sinkhole domain (NXDOMAIN) | resolver DMZ |
| POL-04 | karantina MAC | bridge di `rtr` |

## 4. Pengujian

### 4.1 Cara uji

Setiap kartu serangan dijalankan dari host lab, satu per satu, saat generator trafik normal tetap berjalan. Alert diambil langsung dari Loki,
lalu dinilai harness terhadap kunci jawaban. Semua waktu dalam UTC (WIB = UTC+7). Pengujian dilakukan 16–17 Desember 2026, sebelum dan
sesudah perbaikan di bab 5.

### 4.2 Langkah uji

Semua perintah dijalankan di VM-lab dari folder repo. Kartu dijalankan satu per satu dengan jeda beberapa menit, supaya setiap alert bisa
dipastikan berasal dari kartu yang mana.

**Kartu serangan** (16 Des 2026, setelah perbaikan bab 5 terpasang; hasilnya di SS-4 dan SS-5):

| Jam UTC | Perintah | Yang dilakukan | Alert yang diharapkan |
|---|---|---|---|
| 21:40:10 | `sudo scenarios/beaconing.sh --host office` | 12 koneksi HTTP ke 203.0.113.66 tiap 10 detik | POL-02 (+ POL-06) |
| 21:44:59 | `sudo scenarios/dns_smuggling.sh --host office2` | 120 query TXT berlabel acak 60 karakter ke `*.evil.test` | POL-03 (+ POL-06) |
| 21:49:50 | `sudo scenarios/night_upload.sh --host office3` | upload 80 MB ke 203.0.113.66 | POL-01 (+ POL-06) |
| 21:52:14 | `sudo scenarios/new_device.sh` | mencolok perangkat baru (MAC acak) ke zona office selama 90 detik, lalu mencabutnya | POL-04 |
| 21:56:12 | `sudo scenarios/pol05_forbidden.sh all` | tiga alur terlarang: office→DB:5432, office→DNS internet, data→internet:80 | POL-05 ×3 |
| 22:06:34 | `sudo scenarios/beaconing.sh --host office2 --interval 60 --count 12` | beacon lambat, 12 koneksi tiap 60 detik | POL-02 (SS-6) |

**Mode enforce** (untuk SS-7):
```bash
echo enforce | sudo tee /etc/nfw/fw-mode && sudo /opt/nfw/lab/fw/fw-apply.sh   # 20:33:44 UTC
sudo scenarios/pol05_forbidden.sh all                                              # 20:41:34 UTC
echo audit | sudo tee /etc/nfw/fw-mode && sudo /opt/nfw/lab/fw/fw-apply.sh     # 20:42:51 UTC, kembali ke audit
```

**Mengecek hasil.** Alert diambil langsung dari Loki untuk rentang waktu uji, lalu dinilai harness terhadap kunci jawaban
(`/var/log/nfw-scenarios/runs.jsonl`, ditulis otomatis oleh setiap kartu):
```bash
LOKI=http://10.50.0.5:3100
curl -s -G $LOKI/loki/api/v1/query_range \
  --data-urlencode 'query={job="nfw-alert",source="engine"}' \
  --data-urlencode start=$(date -d 2026-12-16T21:40:00Z +%s)000000000 \
  --data-urlencode end=$(date -d 2026-12-16T22:06:00Z +%s)000000000 \
  | jq -c '.data.result[].values[][1] | fromjson' > /tmp/r1.jsonl
jq -r '[.ts,.policy_id,.src_ip,(.dst_ip//"-"),.severity,.triage.decision,.triage.priority] | @tsv' /tmp/r1.jsonl | sort
python3 tests/harness.py --since 2026-12-16T21:40:00Z --until 2026-12-16T22:06:00Z --alerts /tmp/r1.jsonl --out /tmp/r1.md
```

### 4.3 Ringkasan hasil

| Uji | Hasil |
|---|---|
| Trafik normal 2 jam (live, malam) | 0 alert palsu; dua aktivitas mirip serangan dari generator tidak memicu alert (TN) |
| Lima kartu serangan | 7/7 tes terdeteksi (TP), 0 FN, 0 FP, baik sebelum maupun sesudah perbaikan |
| Threat intel sebagai deteksi sekunder | POL-06 ikut berbunyi di 4/4 kartu yang menyentuh indikator lab |
| Waktu deteksi | alert muncul di Loki 11–37 detik setelah kejadian |
| Beacon lambat (12 × 60 detik) | sebelum perbaikan **tidak terdeteksi**; sesudah perbaikan **terdeteksi** pada koneksi ke-10 |
| Sensor dimatikan (POL-07) | Suricata dan Zeek mati terdeteksi dalam 18–55 detik |
| Lingkaran respon | keempat jenis tindakan berhasil dipasang, diuji, dan dicabut dengan alert asli |
| Firewall enforce | lab-test tetap 5/5 lolos; alur terlarang ditolak |
| Triage | semua alert punya triage note; panel "alert tanpa triage" = 0 |

### 4.4 Deteksi kartu serangan

![SS-4: alert hasil uji](img/ss-4-alert.png)
*SS-4: alert uji ulang 21:40–22:06 UTC, diambil langsung dari Loki. Atas: setiap alert dengan severity dan keputusan triage. Bawah: alasan deteksi setiap policy.*

Isi alert menunjukkan alasan deteksinya:
- **POL-01**: 83,9 MB keluar dari office3 dalam 10 menit.
- **POL-02**: 12 koneksi dengan interval rata-rata 10,01 detik (CV 0,000).
- **POL-03**: query TXT ke `evil.test` dengan label 60 karakter berentropi tinggi. Muncul dua alert, karena Zeek mencatat sisi klien→resolver
  dan sisi resolver→internet.
- **POL-04**: MAC baru 02:97:34:db:70:a6 di zona office, diberi keputusan "perlu dicek" P3, karena perangkat baru belum tentu jahat.
- **POL-05**: tiga alur terlarang (office→DB, office→DNS internet, data→internet) tersambung karena firewall dalam mode audit.

![SS-5: harness](img/ss-5-harness.png)
*SS-5: harness menilai alert dari Loki: semua policy TP, 0 FN, 0 FP; health check office3 yang mirip beacon tetap diam (TN).*

![GRAFANA-08: dashboard setelah uji ulang](img/grafana-08-uji-ulang.png)
*GRAFANA-08: dashboard setelah uji ulang: 16 alert, 0 alert tanpa triage.*

![GRAFANA-04: detail triage](img/grafana-04-triage-pol01.png)
*GRAFANA-04: detail satu alert POL-01 lengkap dengan keempat langkah triage.*

### 4.5 Kesehatan sensor dan respon

![GRAFANA-05: Zeek mati](img/grafana-05-celah-zeek.png)
*GRAFANA-05: grafik laju log Zeek terputus saat Zeek dimatikan (±20:27 UTC); POL-07 memunculkan alert kritis.*

![GRAFANA-06: jejak respon](img/grafana-06-jejak-respon.png)
*GRAFANA-06: jejak empat tindakan respon, masing-masing dari diusulkan sampai dicabut.*

### 4.6 Firewall audit vs enforce

![SS-7: enforce](img/ss-7-enforce.png)
*SS-7: dalam mode enforce, ketiga alur terlarang dari `pol05_forbidden.sh` (20:41 UTC) ditolak firewall (`S0`) dan alert POL-05 turun ke medium. Bandingkan dengan SS-4 (mode audit): alur yang sama tersambung (`SF`) dengan severity high. Sensor tetap melihat percobaan yang ditolak karena salinan paket dibuat sebelum firewall.*

## 5. Masalah yang ditemukan dan perbaikannya

Pengujian menemukan beberapa masalah. Perbaikannya masuk ke branch `dev` sebagai 5 commit (518aa27..ce37e73), dipasang ke runner pada
16 Des 21:30 UTC, lalu diuji ulang.

| ID | Masalah | Penyebab | Perbaikan |
|---|---|---|---|---|
| P1 | Harness tidak bisa menilai jendela tanpa kartu serangan | jendela penilaian selalu mengikuti tes terakhir | opsi `--until` |
| P2 | Triage POL-05 selalu menulis "conn_state (-)" | triage membaca nama field yang salah | baca `conn_states` |
| P3 | Harness menghitung alert POL-06 yang benar sebagai FP | harness hanya mengenal satu policy per tes dan tidak mencocokkan tujuan | cocokkan tujuan; POL-06 sebagai deteksi sekunder |
| P4 | Baseline POL-01 selalu 0 | baseline 7 hari dihitung hanya dari log satu kali polling | riwayat byte per host disimpan lintas polling |
| P5 | Beacon 60 detik tidak terdeteksi | runner hanya membaca 5 menit ke belakang, padahal POL-02 butuh 10 koneksi dalam 15 menit | runner membaca sepanjang jendela deteksi terpanjang (15 menit) |
| P6 | Aktivitas sah dengan jeda acak terdeteksi sebagai beacon | ambang CV 0,2 terlalu longgar (aktivitas sah: CV 0,177–0,1997) | ambang CV 0,2 → 0,15 |

P5 dan P6 dipasang bersama karena P5 sendiri menambah alert palsu POL-02. Dengan jendela 15 menit yang kini terbaca utuh, aktivitas sah
berjeda acak lebih mudah memenuhi syarat 10 koneksi.

![SS-6: beacon lambat](img/ss-6-beacon-lambat.png)
*SS-6: setelah perbaikan, beacon 60 detik dari office2 terdeteksi POL-02 (interval rata-rata 60,01 detik, CV 0,000, TP). Sebelum perbaikan, kartu yang sama tidak menghasilkan alert POL-02.*

## 6. Keterbatasan

| Keterbatasan | Dampak |
|---|---|
| **Pertukaran ambang P6** | Untuk jitter seragam ±j, CV ≈ j/√3. Beacon dengan jitter di atas ±26% kini lolos POL-02 (sebelumnya batasnya ±34,6%). Aktivitas sah terdekat hanya berjarak 0,027 dari ambang. |
| Perbaikan baru diuji ±1 jam pada malam hari | alert palsu POL-02 pada jam kerja baru dinilai lewat simulasi offline |
| Baseline POL-01 butuh waktu | p95 dihitung atas 1008 jendela 10 menit (7 hari) termasuk yang kosong, jadi baru > 0 setelah ±8,5 jam aktivitas; sampai itu keputusan ditentukan ambang minimum 50 MB |
| POL-03 tanpa jumlah query minimum | satu query TXT berlabel panjang sudah cukup untuk alert; belum ada alert palsu teramati, tetapi lookup TXT sah berlabel hash akan terdeteksi |
| Bukti POL-06 bisa tumpang tindih | dengan jendela 15 menit, alert POL-06 berikutnya ikut memuat koneksi yang sudah dilaporkan; jumlah alert tidak bertambah |
| Batas query Loki 5000 baris per polling | puncak teramati ±4.100 baris per 15 menit (82%); trafik ±1,2× puncak itu akan memotong data tertua (runner mencetak peringatan) |
| Cooldown 10 menit | serangan berulang ke tujuan yang sama dalam 10 menit tidak memunculkan alert baru |
| Persetujuan respon | `nfw-respon` mencatat nama penyetuju sebagai teks bebas, tanpa autentikasi; dalam pengujian, perintah persetujuan dijalankan skrip uji |
| Suricata belum masuk triage | triage selalu menulis "belum ada korelasi signature" |
| Agen log host tidak ada di lab | langkah triage "log host" hanya berupa saran pemeriksaan |
| Matriks zona per zona, bukan per host | izin office→dmz:53 juga berlaku ke server web |
| Hanya IPv4 | serangan lewat IPv6 tidak dinilai POL-04/05 |
| SSH di NSG menerima sumber mana pun | permukaan serangan SSH; ditekan dengan login kunci saja |

## 7. Kesimpulan

1. Lab 4 zona dan sensor berjalan sebagai layanan systemd. Mirroring di kernel menyalin setiap paket tepat sekali sebelum firewall, termasuk
   percobaan yang diblok.
2. Keempat kartu serangan beserta POL-05 terdeteksi 7/7 tanpa alert palsu, dengan waktu deteksi 11–37 detik. Celah beacon lambat yang ditemukan
   saat pengujian sudah diperbaiki dan terbukti terdeteksi.
3. Setiap alert punya pengecekan threat intel dan triage note; dashboard menunjukkan 0 alert tanpa triage.
4. Analisis berjalan di zona manajemen yang terpisah (VM-mgmt) dan ditampilkan di dashboard Grafana.
5. Sebagai tambahan, POL-07 mendeteksi sensor mati dalam kurang dari satu menit, dan lingkaran respon berhasil memblokir lalu memulihkan
   keempat jenis tindakan.

