#!/usr/bin/env bash
# Kartu NEW DEVICE (POL-04, ATT&CK T1200 - verifikasi di attack.mitre.org).
# Meniru perangkat tak dikenal yang dicolok ke jaringan kantor, memakai alat Sabil:
#   /opt/nfw/lab/plug-device.sh <nama>    lalu    /opt/nfw/lab/unplug-device.sh <nama>
#
# Alur: colok -> catat IP/MAC ke run log -> buat sedikit trafik -> tunggu supaya Zeek
# dan engine sempat melihatnya -> cabut otomatis (juga saat Ctrl+C).
#
# Pakai:  sudo scenarios/new_device.sh [--name dev1530] [--wait 90] [--keep]
#   --wait  detik sebelum dicabut (default 90; alert POL-04 biasanya < 5 dtk)
#   --keep  jangan dicabut (cabut sendiri: sudo /opt/nfw/lab/unplug-device.sh <nama>)
# Aturan nama plug-device.sh: huruf kecil + angka, maks 10 karakter (tanpa tanda hubung).
source "$(dirname "$(readlink -f "$0")")/lib.sh"

NAME="dev$(date -u +%H%M%S)"            # mis. dev181530 = 9 karakter
WAIT=90 ; KEEP=0
while [ $# -gt 0 ]; do
  case "$1" in
    --name) NAME=$2; shift 2 ;;
    --wait) WAIT=$2; shift 2 ;;
    --keep) KEEP=1; shift ;;
    *) die "opsi tidak dikenal: $1" ;;
  esac
done
[[ "$NAME" =~ ^[a-z0-9]{1,10}$ ]] || die "nama: huruf kecil/angka saja, maks 10 karakter (aturan plug-device.sh)"
[[ "$WAIT" =~ ^[0-9]+$ ]] || die "--wait harus angka (detik)"
require_root
PLUG=/opt/nfw/lab/plug-device.sh ; UNPLUG=/opt/nfw/lab/unplug-device.sh
[ -x "$PLUG" ] || die "$PLUG tidak ada"
[ "$KEEP" -eq 1 ] || [ -x "$UNPLUG" ] || die "$UNPLUG tidak ada (pakai --keep untuk melewati pencabutan)"

PLUGGED=0
cleanup() {   # dipanggil test_finish (lib.sh), termasuk saat Ctrl+C
  if [ "$PLUGGED" -eq 1 ] && [ "$KEEP" -eq 0 ]; then
    "$UNPLUG" "$NAME" >/dev/null 2>&1 && echo "perangkat '$NAME' dicabut" \
      || echo "PERINGATAN: gagal mencabut '$NAME', cabut manual: sudo $UNPLUG $NAME"
  fi
}

test_begin POL-04 new_device "$NAME" "-" "{\"device\":\"$NAME\",\"wait_s\":$WAIT,\"keep\":$KEEP}"
out=$("$PLUG" "$NAME" 2>&1) || { echo "$out"; die "plug-device.sh gagal"; }
PLUGGED=1
echo "$out"

# Catat IP dan MAC perangkat (dari baris "tercolok: ... ip=X mac=Y") ke run log,
# supaya harness bisa mencocokkan alert POL-04 berdasarkan IP.
ip=$(grep -o 'ip=[0-9.]*' <<<"$out" | head -1 | cut -d= -f2)
mac=$(grep -o 'mac=[0-9a-f:]*' <<<"$out" | head -1 | cut -d= -f2)
if [ -n "$ip" ]; then
  T_SRC="\"$ip\""
  runlog device "$TEST_ID" "$T_POL" "$T_CARD" "$T_HOST" "$T_SRC" "$T_DST" "{\"ip\":\"$ip\",\"mac\":\"$mac\"}"
  echo "tercatat di run log: ip=$ip mac=$mac"
else
  echo "PERINGATAN: IP/MAC tidak terbaca dari output plug-device.sh; harness mencocokkan berdasarkan waktu"
fi

# Sedikit trafik dari perangkat baru, supaya pasti terlihat sensor (boleh gagal).
ip netns exec "dev-$NAME" curl -s -o /dev/null --max-time 5 http://web/ 2>/dev/null || true

if [ "$KEEP" -eq 1 ]; then
  echo "--keep: perangkat dibiarkan. Cabut nanti: sudo $UNPLUG $NAME"
else
  echo "menunggu $WAIT dtk sebelum dicabut (Ctrl+C = cabut sekarang)..."
  sleep "$WAIT"
fi
