#!/usr/bin/env bash
# Network Flow Watch - colok perangkat baru ke lab (kartu "New device").
#
#   plug-device.sh <nama> [zona] [mac]
#     nama  huruf kecil/angka, maks 10 karakter (jadi namespace "dev-<nama>")
#     zona  office (default) | dmz | data
#     mac   default acak; isi MAC yang sama untuk mencolok ulang perangkat yang SAMA
#
# Perangkat mendapat IP bebas pertama di .100-.199, lalu langsung "menyala" seperti
# perangkat sungguhan: bertanya DNS dan menghubungi update.test. Tanpa itu, Zeek
# tidak mencatat apa pun (ARP saja tidak masuk conn.log).
# Cabut lagi dengan unplug-device.sh <nama>. Rebuild lab ikut menghapus semua perangkat colokan.
set -euo pipefail
NAME="${1:?pakai: plug-device.sh <nama> [office|dmz|data] [mac]}"
ZONE="${2:-office}"
MAC="${3:-}"

[[ "$NAME" =~ ^[a-z0-9]{1,10}$ ]] || { echo "nama harus huruf kecil/angka, maks 10 karakter" >&2; exit 1; }
case "$ZONE" in
  office) BR=br-off;  NET=192.168.10; IFC=o-rtr ;;
  dmz)    BR=br-dmz;  NET=172.16.10;  IFC=d-rtr ;;
  data)   BR=br-data; NET=172.16.20;  IFC=t-rtr ;;
  *) echo "zona harus office, dmz, atau data" >&2; exit 1 ;;
esac
NS="dev-$NAME"; PORT="p-$NAME"
[ -e /run/netns/rtr ] || { echo "lab belum jalan (namespace rtr tidak ada)" >&2; exit 1; }
[ -e "/run/netns/$NS" ] && { echo "$NS sudah tercolok; cabut dulu dengan unplug-device.sh $NAME" >&2; exit 1; }

# MAC acak "locally administered" (byte pertama 02), atau MAC yang diberikan
if [ -z "$MAC" ]; then
  MAC=$(printf '02:%02x:%02x:%02x:%02x:%02x' $((RANDOM%256)) $((RANDOM%256)) $((RANDOM%256)) $((RANDOM%256)) $((RANDOM%256)))
fi
[[ "$MAC" =~ ^([0-9a-f]{2}:){5}[0-9a-f]{2}$ ]] || { echo "format MAC salah (contoh 02:aa:bb:cc:dd:ee)" >&2; exit 1; }

# IP bebas pertama di .100-.199 (dicek dari semua namespace)
USED=$(for n in $(ip netns list | awk '{print $1}'); do ip -n "$n" -4 -o addr show 2>/dev/null; done | awk '{print $4}' | cut -d/ -f1)
IP=""
for i in $(seq 100 199); do
  grep -qx "$NET.$i" <<<"$USED" || { IP="$NET.$i"; break; }
done
[ -n "$IP" ] || { echo "IP .100-.199 di $ZONE sudah habis" >&2; exit 1; }

ip netns add "$NS"
ip -n "$NS" link set lo up
ip link add "$IFC" netns "$NS" type veth peer name "$PORT" netns rtr
ip -n "$NS" link set "$IFC" address "$MAC"
ip -n "$NS" addr add "$IP/24" dev "$IFC"
ip -n "$NS" link set "$IFC" up
ip -n rtr link set "$PORT" master "$BR"
ip -n rtr link set "$PORT" up
ip -n "$NS" route add default via "$NET.1"
for x in "$NS $IFC" "rtr $PORT"; do set -- $x; ip netns exec "$1" ethtool -K "$2" rx off tx off tso off gso off gro off >/dev/null 2>&1 || true; done
mkdir -p "/etc/netns/$NS"
printf 'nameserver 172.16.10.53\nsearch corp.test\n' > "/etc/netns/$NS/resolv.conf"

# port baru ikut dimirror ke sensor, sama seperti host lain
ip netns exec rtr nft "add chain netdev tap in_$PORT { type filter hook ingress device \"$PORT\" priority 0; }"
ip netns exec rtr nft "add rule netdev tap in_$PORT dup to \"mon0\""

# "menyala": DNS + cek update, seperti perangkat sungguhan saat pertama tersambung
sleep 1
ip netns exec "$NS" getent hosts update.test >/dev/null 2>&1 || true
ip netns exec "$NS" curl -s -m 5 -o /dev/null http://update.test/ || true

echo "tercolok: $NS zona=$ZONE ip=$IP mac=$MAC"
