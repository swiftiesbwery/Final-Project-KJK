#!/usr/bin/env bash
# Network Flow Watch - spike S1: lab zona di dalam satu VM (network namespace).
#
# Topologi (alamat meniru lab Assignment 2):
#   office 192.168.10.50 ─┐
#   dmz    172.16.10.10  ─┼─ rtr (router + firewall) ── edge (NAT) ── inet 203.0.113.66
#   data   172.16.20.10  ─┘        │ mirror semua paket yang MASUK ke rtr
#                                  └─ mon0 ══ sens0 (namespace "sensor", tanpa IP)
#
# NAT sengaja ditaruh di edge (setelah sensor), jadi sensor selalu melihat IP internal.
# Jalankan sebagai root. Hanya membuat namespace; tidak menyentuh eth0 VM.
#
#   OFFLOAD=off|on  (default off)  off = matikan checksum/TSO/GRO offload di semua veth
#   TAP=nft|tc      (default nft)  nft = nftables netdev "dup"; tc = tc u32 + mirred
set -euo pipefail
OFFLOAD="${OFFLOAD:-off}"
TAP="${TAP:-nft}"
NS="office dmz data rtr edge inet sensor"

# Hentikan Zeek sebelum namespace lama dihapus, supaya tidak tertinggal di namespace lama.
systemctl stop zeek-sensor 2>/dev/null || true

for ns in $NS; do ip netns del "$ns" 2>/dev/null || true; done
for ns in $NS; do ip netns add "$ns"; ip -n "$ns" link set lo up; done

link() { # link <nsA> <ifA> <nsB> <ifB>
  ip link add "$2" type veth peer name "$4"
  ip link set "$2" netns "$1"; ip link set "$4" netns "$3"
  ip -n "$1" link set "$2" up; ip -n "$3" link set "$4" up
}
link office o-rtr  rtr r-off
link dmz    d-rtr  rtr r-dmz
link data   t-rtr  rtr r-data
link rtr    r-edge edge e-rtr
link edge   e-out  inet i-edge
link rtr    mon0   sensor sens0

ip -n office addr add 192.168.10.50/24 dev o-rtr; ip -n office route add default via 192.168.10.1
ip -n dmz    addr add 172.16.10.10/24  dev d-rtr; ip -n dmz    route add default via 172.16.10.1
ip -n data   addr add 172.16.20.10/24  dev t-rtr; ip -n data   route add default via 172.16.20.1
ip -n rtr addr add 192.168.10.1/24 dev r-off
ip -n rtr addr add 172.16.10.1/24  dev r-dmz
ip -n rtr addr add 172.16.20.1/24  dev r-data
ip -n rtr addr add 10.255.0.1/30   dev r-edge
ip -n rtr route add default via 10.255.0.2
ip -n edge addr add 10.255.0.2/30  dev e-rtr
ip -n edge addr add 203.0.113.1/24 dev e-out
for p in 192.168.10.0/24 172.16.10.0/24 172.16.20.0/24; do ip -n edge route add "$p" via 10.255.0.1; done
ip -n inet addr add 203.0.113.66/24 dev i-edge   # "internet"/penyerang: tidak punya rute ke zona internal
for ns in rtr edge; do ip netns exec "$ns" sysctl -qw net.ipv4.ip_forward=1; done

ip netns exec edge nft -f - <<'EOF'
table ip nat {
  chain post {
    type nat hook postrouting priority 100;
    oifname "e-out" ip saddr { 192.168.10.0/24, 172.16.10.0/24, 172.16.20.0/24 } masquerade
  }
}
EOF

# Offload di veth membuat salinan paket punya checksum "salah" dan frame raksasa (>MTU).
# Zeek/Suricata bisa membuang paket semacam itu dari analisis, jadi default-nya dimatikan.
if [ "$OFFLOAD" = off ]; then
  for pair in "office o-rtr" "dmz d-rtr" "data t-rtr" "rtr r-off" "rtr r-dmz" "rtr r-data" \
              "rtr r-edge" "edge e-rtr" "edge e-out" "inet i-edge" "rtr mon0" "sensor sens0"; do
    set -- $pair
    ip netns exec "$1" ethtool -K "$2" rx off tx off tso off gso off gro off >/dev/null 2>&1 || true
  done
fi

# Mirror: setiap paket yang MASUK ke router disalin ke mon0 -> sens0.
# Hanya ingress, supaya paket yang lewat router (masuk lalu keluar) tidak tersalin dua kali.
# Ingress terjadi sebelum firewall, jadi paket yang nanti diblok tetap terekam.
for i in r-off r-dmz r-data r-edge; do
  if [ "$TAP" = nft ]; then
    ip netns exec rtr nft add table netdev tap 2>/dev/null || true
    ip netns exec rtr nft "add chain netdev tap in_$i { type filter hook ingress device \"$i\" priority 0; }"
    ip netns exec rtr nft "add rule netdev tap in_$i dup to \"mon0\""
  else
    ip netns exec rtr tc qdisc add dev "$i" clsact
    ip netns exec rtr tc filter add dev "$i" ingress protocol all u32 match u32 0 0 action mirred egress mirror dev mon0
  fi
done
# Nyalakan Zeek lagi: sekarang ia masuk ke namespace sensor yang baru.
systemctl start zeek-sensor 2>/dev/null || true

echo "lab up (OFFLOAD=$OFFLOAD TAP=$TAP)"
