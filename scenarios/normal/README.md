# Generator trafik normal (nfw-generator)

Membuat trafik kantor normal di lab, termasuk aktivitas sah yang mirip serangan (bahan uji FP).

| Aktivitas | Dari -> ke | Uji |
|---|---|---|
| Browsing web internal & internet | office/office2/office3 -> web, www.test, *.cdn.test | baseline |
| Query database | dmz -> db:5432 | baseline |
| Cek update ~1 jam sekali | office -> update.test | baseline |
| Health check tiap tepat 30 dtk | office3 -> web | FP POL-02 |
| Nama CDN acak 32 hex | office -> <hex>.cdn.test | FP POL-03 |
| Backup 80 MB pukul 01:30 WIB | data -> backup.test:443 | FP POL-01 |

Catatan aktivitas: `/var/log/nfw-generator/activity.jsonl` (dipakai harness untuk membedakan TP/FP).

## Uji coba
    sudo ./generator.sh selftest   # semua rc 0, contoh-tidak-boleh.com rc 99

## Pasang di VM-lab
    sudo install -D -m 755 generator.sh /opt/nfw/scenarios/normal/generator.sh
    sudo install -m 644 nfw-generator.service /etc/systemd/system/
    sudo mkdir -p /etc/systemd/system/nfw-generator.service.d
    sudo cp /etc/systemd/system/zeek-sensor.service.d/nfw-lab.conf /etc/systemd/system/nfw-generator.service.d/
    sudo systemctl add-wants nfw-lab.service nfw-generator.service
    sudo systemctl daemon-reload
    sudo systemctl enable --now nfw-generator

## Cek
    systemctl status nfw-generator
    sudo /opt/nfw/lab/cek-namespace.sh | grep -i TERTINGGAL   # harus kosong
    sudo tail -f /var/log/nfw-generator/activity.jsonl
