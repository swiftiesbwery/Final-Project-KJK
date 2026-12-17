# Lingkaran perbaikan firewall (`nfw_respon.py`)

Alert yang sudah di-triage bisa diubah menjadi aturan blokir. Setiap aturan harus **disetujui manusia** dulu, lalu diuji ulang, dan otomatis kedaluwarsa. Tindakan diturunkan dari isi alert dan dipilih yang **paling sempit**.

```
alert ─► usul ─► setujui (manusia) ─► terpasang ─► uji ulang
           └─► tolak                    ├─► cabut (rollback)
                                        └─► kedaluwarsa otomatis
```

## Tindakan per policy

| Policy | Tindakan | Di mana | Efek |
|---|---|---|---|
| POL-01, POL-02, POL-06 | `blok_ip` | set `inet nfw_respon blok_ip` di `rtr` | IP luar diblok dua arah |
| POL-05 | `blok_alur` | set `inet nfw_respon blok_alur` di `rtr` | hanya satu alur `src → dst:port/proto` |
| POL-03 | `sinkhole` | `/etc/unbound/nfw-sinkhole.conf` | domain dijawab NXDOMAIN oleh resolver DMZ |
| POL-04 | `karantina` | set `bridge nfw_respon karantina_mac` di `rtr` | frame dari MAC perangkat dibuang |

- Blokir di router memakai set nftables **dengan timeout**, jadi akan hilang sendiri walaupun state-nya rusak.
- Sensor tetap melihat percobaan yang diblok, karena mirror mengambil salinan sebelum firewall. Dengan begitu efek blokir bisa dibuktikan di log Zeek (koneksi `S0`).
- IP berikut **dilindungi** dan tidak akan pernah diblok, karena memblokirnya memutus seluruh lab: 203.0.113.1 (edge), 10.255.0.1/2 (link rtr–edge), 172.16.10.53 (resolver).

## Perintah

Dijalankan di VM-lab sebagai root (`nfw-respon` adalah symlink ke skrip ini):

```bash
sudo nfw-respon usul alert.jsonl                 # buat usulan dari alert (file, JSONL, atau - untuk stdin)
sudo nfw-respon daftar                           # semua usulan dan statusnya
sudo nfw-respon setujui <alert_id> --oleh NAMA --durasi 24h
sudo nfw-respon tolak   <alert_id> --oleh NAMA
sudo nfw-respon uji     <alert_id>               # tes ulang: koneksi harus ditolak
sudo nfw-respon cabut   <alert_id> --oleh NAMA   # rollback
sudo nfw-respon kedaluwarsa                      # tandai yang habis masa berlakunya
sudo nfw-respon pulihkan                         # pasang ulang blokir aktif setelah lab restart
```

- `kedaluwarsa` dijalankan otomatis setiap 5 menit oleh `nfw-respon-kedaluwarsa.timer`.
- `pulihkan` dipanggil otomatis oleh `fw-apply.sh`, jadi blokir aktif tetap terpasang setelah lab dibangun ulang.

## Contoh satu putaran

Alert POL-05 (office langsung ke database 5432): tersambung, diusulkan, disetujui, uji ulang PASS, dicabut, tersambung lagi.

![Satu putaran blok_alur office ke database 5432](img/respon-blok-alur.png)

Jejaknya di `conn.log` Zeek. Dibaca dari bawah: SF sebelum blokir, S0 dari uji ulang, S0 dari percobaan saat diblok, SF setelah dicabut. Percobaan yang diblok tetap tercatat, karena sensor mengambil salinan sebelum firewall.

![conn.log office ke database 5432: SF, S0, S0, SF](img/respon-zeek-conn.png)

## Jejak audit

Setiap langkah ditulis sebagai satu baris JSON dengan field `peristiwa` (`diusulkan`, `disetujui`, `dipasang`, `ditolak`, `uji_ulang`, `dicabut`, `kedaluwarsa`) ke `/var/log/nfw/respon.jsonl` dan dikirim Alloy ke Loki dengan label `job="nfw-respon"`. Isi field `response` pada skema alert (`status`, `approved_by`, `applied_at`, `expires_at`) bisa diambil dari jejak ini.

```
{job="nfw-respon"} | json
```

![Jejak nfw-respon di Grafana Explore](img/respon-loki.png)

State usulan disimpan di `/var/lib/nfw/respon/state.json`.

## Letak file

| Di repo | Di VM-lab |
|---|---|
| `response/nfw_respon.py` | `/opt/nfw/response/nfw_respon.py` (+ symlink `/usr/local/sbin/nfw-respon`) |
| `lab/systemd/nfw-respon-kedaluwarsa.{service,timer}` | `/etc/systemd/system/` |
| `lab/dns/nfw-sinkhole.conf` | `/etc/unbound/nfw-sinkhole.conf` (ditulis ulang oleh skrip) |
