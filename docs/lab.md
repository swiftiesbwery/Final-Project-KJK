# Lab jaringan (VM-lab)

Seluruh jaringan kantor tiruan berjalan di dalam **satu VM** sebagai network namespace. Azure tidak menyediakan port mirroring, jadi router, sensor, dan semua host harus berada di satu kernel supaya trafiknya bisa disalin ke sensor.

## Topologi

![Topologi lab v2](img/topologi-lab.png)

Rincian antarmuka:

```
 office  .50 ┐                                         ┌ inet .66 (penyerang)
 office2 .51 ┼ br-off  192.168.10.1 ┐                  │
 office3 .52 ┘                      │                  │
 dmz     .10 ┬ br-dmz  172.16.10.1  ┼ rtr ── r-edge ── edge (NAT, br-out 203.0.113.1)
 dns     .53 ┘                      │  │               │
 data    .10 ─ br-data 172.16.20.1  ┘  │               └ ext  .80 (internet sah)
                                       └ mon0 ══ sens0 (namespace sensor, tanpa IP)
```

| Zona | Subnet | Host | Layanan |
|---|---|---|---|
| office | 192.168.10.0/24 | `office` .50, `office2` .51, `office3` .52 | klien karyawan |
| dmz | 172.16.10.0/24 | `dmz` .10, `dns` .53 | web nginx (HTTP/HTTPS, `/upload`), resolver Unbound |
| data | 172.16.20.0/24 | `data` .10 | PostgreSQL 16 |
| internet | 203.0.113.0/24 | `inet` .66, `ext` .80 | `inet` = penyerang (web + DNS `evil.test`), `ext` = internet sah (web, `update.test`, `backup.test`) |

- **Mirror.** Setiap paket yang *masuk* ke `rtr`, baik dari port tiap host maupun dari `r-edge`, disalin ke `mon0` dengan nftables `netdev ingress … dup to "mon0"`. Paket tersalin **sekali**, **sebelum firewall**, dengan IP dan MAC asli. Karena itu sensor tetap melihat percobaan koneksi yang diblok.
- **NAT** dilakukan di `edge`, setelah sensor, jadi sensor selalu melihat IP internal.
- **MAC tetap** dengan pola `02:00:00:<zona>:00:<oktet>`. Kode zonanya `0a` office, `0d` dmz, `da` data, `ed` link rtr–edge, `ee` internet. Rebuild lab tidak membuat semua host terdeteksi sebagai "perangkat baru".
- **Offload dimatikan** di semua veth, supaya salinan di sensor tidak berisi checksum salah atau frame raksasa.

## DNS

| Komponen | Namespace | Peran |
|---|---|---|
| Unbound (`nfw-resolver`) | `dns` 172.16.10.53 | Resolver kantor. Zona statis `corp.test`. `evil.test` diteruskan ke 203.0.113.66, selain itu ke 203.0.113.80 |
| dnsmasq (`nfw-dns@inet`) | `inet` | DNS milik penyerang (`evil.test`) |
| dnsmasq (`nfw-dns@ext`) | `ext` | DNS "internet" untuk semua nama lain |

Setiap namespace klien memakai `/etc/netns/<ns>/resolv.conf` (`nameserver 172.16.10.53`, `search corp.test`). Satu query dari klien tercatat **dua kali** di `dns.log` Zeek: klien→resolver, lalu resolver→internet.

## Menjalankan lab

Lab dijalankan oleh systemd, **bukan** dengan menjalankan `lab-up.sh` secara manual:

```bash
sudo systemctl status nfw-lab        # status
sudo systemctl restart nfw-lab       # bangun ulang lab beserta semua layanannya
```

- `nfw-lab.service` (oneshot) menjalankan `lab-up.sh` saat start dan `lab-down.sh` saat stop.
- Semua layanan yang hidup di dalam namespace lab (lihat `lab/systemd/nfw-lab.wants.txt`) diberi drop-in `nfw-lab.conf` (`Requires=`, `After=`, `PartOf=nfw-lab.service`). Akibatnya, saat lab dibangun ulang, layanan itu ikut dimatikan dan dinyalakan lagi di namespace yang baru.
- `lab-up.sh` memasang firewall router di akhir (`lab/fw/fw-apply.sh`). Kalau firewall gagal dipasang, lab tetap jalan dan muncul peringatan.

> **Penting untuk anggota tim.** `restart nfw-lab` mematikan sensor selama beberapa detik dan menghapus perangkat colokan. Umumkan di grup sebelum menjalankannya.

### Menambah layanan baru ke lab

Layanan yang dijalankan di namespace lab (`ip netns exec …` atau `NetworkNamespacePath=`) harus ditempelkan ke `nfw-lab.service`. Kalau tidak, layanan itu akan tertinggal di namespace lama setelah lab dibangun ulang.

```bash
sudo mkdir -p /etc/systemd/system/<layanan>.service.d
sudo cp lab/systemd/nfw-lab.conf /etc/systemd/system/<layanan>.service.d/
sudo systemctl add-wants nfw-lab.service <layanan>.service
sudo systemctl daemon-reload
```

`ExecStart` layanan **tidak boleh** memanggil `systemctl start/restart` layanan lab lain, karena hal itu membuat systemd deadlock.

### Mengecek proses yang tertinggal

```bash
sudo /opt/nfw/lab/cek-namespace.sh
```

Perintah ini menampilkan proses per namespace lab. Baris yang berlabel `TERTINGGAL` adalah proses yang masih hidup di namespace yang sudah dihapus. Setelah restart lab, seharusnya tidak ada baris `TERTINGGAL`.

![Hasil cek-namespace.sh: setiap proses berada di namespace lab yang benar](img/cek-namespace.png)

## Uji fondasi (`lab-test.sh`)

```bash
cd ~ && sudo /opt/nfw/lab/lab-test.sh
```

| Tes | Yang dibuktikan |
|---|---|
| T1 | Transfer 1 MB office→dmz tercatat di sensor **sekali** (bukan 2 MB) |
| T2 | Transfer data→internet: sensor melihat IP internal, internet melihat IP hasil NAT 203.0.113.1 |
| T3 | Paket yang diblok router tetap terekam sensor dan memang tidak dijawab |
| T4 | Tidak ada checksum salah atau frame raksasa di salinan |
| T5 | MAC asli perangkat office terlihat di salinan (dasar deteksi perangkat baru) |

![Hasil lab-test.sh: T1 sampai T5 PASS](img/lab-test.png)

Skrip ini membuka izin sementara di firewall router untuk port uji 9000/9001, lalu menghapusnya lagi saat selesai, termasuk saat dihentikan dengan Ctrl+C. Firewall yang terpasang tidak diubah.

## Mencolok perangkat baru (skenario POL-04)

```bash
sudo /opt/nfw/lab/plug-device.sh <nama> [office|dmz|data] [mac]
sudo /opt/nfw/lab/unplug-device.sh <nama>
```

- Perangkat menjadi namespace `dev-<nama>`, mendapat IP bebas pertama di `.100–.199`, dan MAC acak (byte pertama `02`) kecuali MAC diberikan. Isi MAC yang sama untuk mencolok ulang perangkat yang sama.
- Setelah tercolok, perangkat langsung bertanya DNS dan menghubungi `update.test` seperti perangkat sungguhan. Tanpa trafik IP, Zeek tidak mencatat apa pun (ARP saja tidak masuk `conn.log`).
- Restart lab ikut menghapus semua perangkat colokan.

## Letak file

| Di repo | Di VM-lab |
|---|---|
| `lab/lab-up.sh`, `lab-down.sh`, `lab-test.sh`, `plug-device.sh`, `unplug-device.sh`, `cek-namespace.sh` | `/opt/nfw/lab/` |
| `lab/systemd/*` | `/etc/systemd/system/` (drop-in di `<layanan>.service.d/`) |
| `lab/dns/nfw-resolver.conf`, `nfw-sinkhole.conf` | `/etc/unbound/` |
| `lab/dns/dnsmasq-*.conf` | `/etc/nfw/dns/` |
| `lab/web/nginx-*.conf` | `/etc/nfw/web/` |
| `lab/db/postgresql-nfw.conf`, `pg_hba-nfw.conf` | `/etc/postgresql/16/main/` |

Sertifikat TLS (`/etc/nfw/web/*.key`) dan password database (`/etc/nfw/db/app.pgpass`) hanya ada di VM dan **tidak** disimpan di repo.

## Paket yang ditahan sampai demo

Update otomatis (unattended-upgrades) me-restart service yang paketnya diperbarui. Supaya lab tidak restart mendadak,
paket lab dan sensor ditahan dengan `apt-mark hold`:

- VM-lab: nginx, nginx-common, postgresql-16, postgresql-common, unbound, dnsmasq-base, suricata, zeek-8.0, zeek-8.0-core, zeek-8.0-client, zeekctl-8.0, alloy, tcpdump, fprobe, nfdump
- VM-mgmt: grafana, loki

Selama ditahan, paket ini tidak menerima update keamanan. Setelah demo: `sudo apt-mark unhold <paket>`.
