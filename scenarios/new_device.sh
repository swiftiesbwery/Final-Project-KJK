#!/usr/bin/env bash
# Kartu NEW DEVICE (POL-04, ATT&CK T1200 - verifikasi di attack.mitre.org).
# Meniru perangkat tak dikenal yang dicolok ke jaringan kantor, memakai alat milik Sabil:
#   /opt/nfw/lab/plug-device.sh <nama>
# Setiap tes memakai nama baru supaya perangkat tidak "sudah dikenal" dari tes sebelumnya.
#
# Pakai:  sudo scenarios/new_device.sh [--name rogue-1630]
# TODO(cek dengan Sabil): IP/MAC perangkat baru dan cara mencabutnya; diisi ke run log kalau tersedia.
source "$(dirname "$(readlink -f "$0")")/lib.sh"

# plug-device.sh Sabil: nama hanya huruf kecil + angka, maks 10 karakter (tanpa tanda hubung).
NAME="dev$(date -u +%H%M%S)"            # mis. dev181530 = 9 karakter
while [ $# -gt 0 ]; do
  case "$1" in
    --name) NAME=$2; shift 2 ;;
    *) die "opsi tidak dikenal: $1" ;;
  esac
done
[[ "$NAME" =~ ^[a-z0-9]{1,10}$ ]] || die "nama: huruf kecil/angka saja, maks 10 karakter (aturan plug-device.sh)"
require_root
PLUG=/opt/nfw/lab/plug-device.sh
[ -x "$PLUG" ] || die "$PLUG tidak ada"

# Perangkat baru belum punya IP tetap di HOST_IP, jadi src_ip di run log null; harness mencocokkan
# alert POL-04 berdasarkan waktu.
test_begin POL-04 new_device "$NAME" "-" "{\"device\":\"$NAME\"}"
"$PLUG" "$NAME"
echo "perangkat '$NAME' dicolok. Cek: ip netns list | grep $NAME"
