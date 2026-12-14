#!/usr/bin/env bash
# Network Flow Watch - lab v2: jaringan kantor tiruan di dalam satu VM (network namespace).
#
#  office  .50 ┐                                         ┌ inet .66 (penyerang)
#  office2 .51 ┼ br-off  192.168.10.1 ┐                  │
#  office3 .52 ┘                      │                  │
#  dmz     .10 ┬ br-dmz  172.16.10.1  ┼ rtr ── r-edge ── edge (NAT, br-out 203.0.113.1)
#  dns     .53 ┘                      │  │               │
#  data    .10 ─ br-data 172.16.20.1  ┘  │               └ ext  .80 (internet sah)
#                                        └ mon0 ══ sens0 (namespace sensor, tanpa IP)
#
# Mirror: setiap paket yang MASUK ke rtr (dari port tiap host dan dari r-edge) disalin
# ke mon0. Paket tersalin sekali, sebelum firewall, dengan IP dan MAC asli.
# NAT ada di edge (setelah sensor), jadi sensor selalu melihat IP internal.
# MAC dibuat tetap supaya rebuild lab tidak membuat semua host jadi "perangkat baru".
# Kode zona di MAC: 0a office, 0d dmz, da data, ed link rtr-edge, ee internet.
# Dijalankan oleh systemd lewat nfw-lab.service, JANGAN dijalankan manual:
#   sudo systemctl restart nfw-lab
# Service yang hidup di dalam namespace lab menempel ke nfw-lab.service (drop-in nfw-lab.conf),
# jadi systemd yang mematikan dan menyalakan mereka. Tidak menyentuh eth0 VM.
set -euo pipefail
OFFLOAD="${OFFLOAD:-off}"

# namespace lama (v1) ikut disebut supaya sisa versi sebelumnya ikut terhapus
NS="office office2 office3 dmz dns data rtr edge inet ext sensor"

# ns   antarmuka  ip/prefix         gateway       mac                bridge   port-di-rtr
ZONE_HOSTS="
office  o-rtr 192.168.10.50/24 192.168.10.1 02:00:00:0a:00:50 br-off  p-office
office2 o-rtr 192.168.10.51/24 192.168.10.1 02:00:00:0a:00:51 br-off  p-office2
office3 o-rtr 192.168.10.52/24 192.168.10.1 02:00:00:0a:00:52 br-off  p-office3
dmz     d-rtr 172.16.10.10/24  172.16.10.1  02:00:00:0d:00:10 br-dmz  p-dmz
dns     d-rtr 172.16.10.53/24  172.16.10.1  02:00:00:0d:00:53 br-dmz  p-dns
data    t-rtr 172.16.20.10/24  172.16.20.1  02:00:00:da:00:10 br-data p-data
"
# bridge di rtr: nama  ip/prefix        mac
BRIDGES="
br-off  192.168.10.1/24 02:00:00:0a:00:01
br-dmz  172.16.10.1/24  02:00:00:0d:00:01
br-data 172.16.20.1/24  02:00:00:da:00:01
"
# host internet: ns antarmuka ip/prefix mac port-di-edge (tanpa rute ke zona internal)
INET_HOSTS="
inet i-edge 203.0.113.66/24 02:00:00:ee:00:66 x-inet
ext  i-edge 203.0.113.80/24 02:00:00:ee:00:80 x-ext
"


# perangkat colokan (plug-device.sh) ikut dicabut saat lab di-rebuild
for ns in $(ip netns list | awk '{print $1}' | grep '^dev-' || true); do ip netns del "$ns"; rm -rf "/etc/netns/$ns"; done
for ns in $NS; do ip netns del "$ns" 2>/dev/null || true; done
for ns in $NS; do ip netns add "$ns"; ip -n "$ns" link set lo up; done

# veth langsung dibuat di namespace tujuan, jadi nama yang sama (o-rtr) aman dipakai berulang
veth() { # veth <nsA> <ifA> <nsB> <ifB>
  ip link add "$2" netns "$1" type veth peer name "$4" netns "$3"
  ip -n "$1" link set "$2" up; ip -n "$3" link set "$4" up
}

# --- rtr: bridge per zona ---
echo "$BRIDGES" | while read -r br ip mac; do
  [ -n "$br" ] || continue
  ip -n rtr link add "$br" type bridge
  ip -n rtr link set "$br" address "$mac"
  ip -n rtr addr add "$ip" dev "$br"
  ip -n rtr link set "$br" up
done

# --- host di zona internal ---
echo "$ZONE_HOSTS" | while read -r ns ifc ip gw mac br port; do
  [ -n "$ns" ] || continue
  veth "$ns" "$ifc" rtr "$port"
  ip -n "$ns" link set "$ifc" address "$mac"
  ip -n "$ns" addr add "$ip" dev "$ifc"
  ip -n "$ns" route add default via "$gw"
  # resolver kantor untuk host ini (dipasang otomatis oleh "ip netns exec")
  mkdir -p "/etc/netns/$ns"
  printf 'nameserver 172.16.10.53\nsearch corp.test\n' > "/etc/netns/$ns/resolv.conf"
  ip -n rtr link set "$port" master "$br"
done

# --- rtr <-> edge ---
veth rtr r-edge edge e-rtr
ip -n rtr  link set r-edge address 02:00:00:ed:00:01
ip -n edge link set e-rtr  address 02:00:00:ed:00:02
ip -n rtr  addr add 10.255.0.1/30 dev r-edge
ip -n edge addr add 10.255.0.2/30 dev e-rtr
ip -n rtr  route add default via 10.255.0.2
for p in 192.168.10.0/24 172.16.10.0/24 172.16.20.0/24; do ip -n edge route add "$p" via 10.255.0.1; done

# --- edge: bridge ke internet + host internet ---
ip -n edge link add br-out type bridge
ip -n edge link set br-out address 02:00:00:ee:00:01
ip -n edge addr add 203.0.113.1/24 dev br-out
ip -n edge link set br-out up
echo "$INET_HOSTS" | while read -r ns ifc ip mac port; do
  [ -n "$ns" ] || continue
  veth "$ns" "$ifc" edge "$port"
  ip -n "$ns" link set "$ifc" address "$mac"
  ip -n "$ns" addr add "$ip" dev "$ifc"
  ip -n edge link set "$port" master br-out
done

for ns in rtr edge; do ip netns exec "$ns" sysctl -qw net.ipv4.ip_forward=1; done

ip netns exec edge nft -f - <<'EOF'
table ip nat {
  chain post {
    type nat hook postrouting priority 100;
    oifname "br-out" ip saddr { 192.168.10.0/24, 172.16.10.0/24, 172.16.20.0/24 } masquerade
  }
}
EOF

# --- sensor ---
veth rtr mon0 sensor sens0

# Offload di veth membuat salinan paket punya checksum "salah" dan frame raksasa (>MTU).
# Dimatikan di SEMUA veth di semua namespace (otomatis ikut kalau ada host baru).
if [ "$OFFLOAD" = off ]; then
  for ns in $NS; do
    for dev in $(ip -n "$ns" -o link show type veth | awk -F': ' '{print $2}' | cut -d@ -f1); do
      ip netns exec "$ns" ethtool -K "$dev" rx off tx off tso off gso off gro off >/dev/null 2>&1 || true
    done
  done
fi

# Mirror: satu chain ingress per port host + r-edge. Hanya ingress, supaya paket yang
# lewat router (masuk lalu keluar) tidak tersalin dua kali. Ingress terjadi sebelum
# firewall, jadi paket yang nanti diblok tetap terekam.
ip netns exec rtr nft add table netdev tap
for i in $(echo "$ZONE_HOSTS" | awk 'NF{print $7}') r-edge; do
  ip netns exec rtr nft "add chain netdev tap in_$i { type filter hook ingress device \"$i\" priority 0; }"
  ip netns exec rtr nft "add rule netdev tap in_$i dup to \"mon0\""
done


# Firewall router dari zones.yaml#allowed_flows + port-forward edge (mode: /etc/nfw/fw-mode).
# Kalau gagal (mis. zones.yaml salah tulis), lab tetap naik TANPA firewall supaya sensor tetap jalan,
# dan peringatannya tercatat di journal nfw-lab.
/opt/nfw/lab/fw/fw-apply.sh || echo "PERINGATAN: firewall router GAGAL dipasang, lab berjalan tanpa firewall" >&2

echo "lab v2 up (OFFLOAD=$OFFLOAD)"
