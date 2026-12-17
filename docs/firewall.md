# Firewall antar-zona

Firewall router lab dibuat otomatis dari **matriks zona** di `policy/zones.yaml#allowed_flows`. Daftar yang sama juga dipakai detektor POL-05, jadi aturan firewall dan aturan deteksi tidak bisa berbeda.

## Matriks zona (v1)

| Dari → Ke | Protokol / port | Alasan |
|---|---|---|
| office → dmz | tcp 80, 443 · udp/tcp 53 · icmp | web internal, DNS ke resolver, ping |
| office → internet | tcp 80, 443 · icmp | web karyawan, ping |
| dmz → data | tcp 5432 | aplikasi web → PostgreSQL |
| dmz → internet | udp/tcp 53 | resolver → DNS luar |
| data → dmz | udp/tcp 53 | DNS ke resolver |
| data → internet | tcp 443 | backup terjadwal (`backup.test`) |
| internet → dmz | tcp 80, 443 | web publik (port-forward di edge) |

Selain alur di atas dianggap **pelanggaran**. Yang sengaja ditolak antara lain dmz/data → office, internet → office/data, office → data langsung, dan DNS langsung ke internet dari office/data. DNS wajib lewat resolver DMZ, supaya sinkhole bisa bekerja.

Balasan dari koneksi yang diizinkan otomatis lewat (`ct state established,related`).

## Mode audit dan enforce

Mode dibaca dari `/etc/nfw/fw-mode`:

| Mode | Pelanggaran |
|---|---|
| `audit` (default) | hanya dihitung (counter), trafik tetap lewat |
| `enforce` | dihitung lalu di-drop |

```bash
cat /etc/nfw/fw-mode                                   # mode sekarang
echo enforce | sudo tee /etc/nfw/fw-mode               # ganti mode
sudo /opt/nfw/lab/fw/fw-apply.sh                       # pasang ulang
sudo ip netns exec rtr nft list chain inet fw forward   # lihat aturan dan counter
```

![Chain forward di router: satu aturan per alur dengan counter dan alasan, diakhiri penghitung pelanggaran](img/firewall-rtr.png)

## Cara kerja `fw-apply.sh`

1. `gen-rtr-fw.py` mengubah `zones.yaml` menjadi tabel nftables `inet fw` (satu aturan per alur, dengan komentar alasannya).
2. Hasilnya dicek dulu dengan `nft -c`. Kalau ada yang salah, firewall lama tetap utuh.
3. Tabel diganti secara atomik di namespace `rtr`.
4. Port-forward di `edge` dipasang (`edge-portforward.nft`: 203.0.113.1:80/443 → 172.16.10.10).
5. Blokir aktif dari lingkaran perbaikan dipasang ulang (`nfw_respon.py pulihkan`).

Skrip ini aman dijalankan berulang kali. `lab-up.sh` memanggilnya otomatis. Setelah mengubah `zones.yaml` atau mode, jalankan ulang secara manual. Jika gagal, lab tetap berjalan tanpa firewall (*fail-open*) dan muncul peringatan, supaya sensor tidak ikut mati.

Firewall ini hanya menyentuh tabel `inet fw` di namespace `rtr`. Tabel blokir dari lingkaran perbaikan (`nfw_respon`) terpisah dan tidak ikut terhapus.

## Letak file

| Di repo | Di VM-lab |
|---|---|
| `policy/zones.yaml` | `/opt/nfw/policy/zones.yaml` |
| `lab/fw/gen-rtr-fw.py`, `fw-apply.sh`, `edge-portforward.nft` | `/opt/nfw/lab/fw/` |
| — | `/etc/nfw/fw-mode` |
