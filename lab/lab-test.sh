#!/usr/bin/env bash
# Network Flow Watch - spike S1: uji lab hasil lab-up.sh. Jalankan sebagai root.
# Butuh: tcpdump, nc (netcat-openbsd), nft, awk.
#   T1  transfer 1 MB office->dmz terhitung SEKALI di sensor (bukan 2 MB)
#   T2  transfer 1 MB data->internet: sensor melihat IP internal, internet melihat IP hasil NAT
#   T3  paket yang diblok firewall router tetap terekam sensor, dan memang tidak dijawab
#   T4  tidak ada checksum salah / frame raksasa di salinan (offload sudah mati)
#   T5  MAC asli perangkat office terlihat di salinan (dasar deteksi "New device")
set -uo pipefail
labtest_bersih() { # hapus semua sisa uji: tabel labtest + izin sementara di firewall router
  ip netns exec rtr nft delete table inet labtest 2>/dev/null || true
  for h in $(ip netns exec rtr nft -a list chain inet fw forward 2>/dev/null | awk '/comment "labtest"/{print $NF}'); do
    ip netns exec rtr nft delete rule inet fw forward handle "$h"
  done
}
trap labtest_bersih EXIT
OUT="${OUT:-./out}"; rm -rf "$OUT"; mkdir -p "$OUT"
SIZE=1000000; FAILS=0
head -c $SIZE /dev/urandom > "$OUT/blob"
pass() { echo "PASS $*"; }
fail() { echo "FAIL $*"; FAILS=$((FAILS+1)); }
dups() { # dups <pcap> <filter> -> jumlah segmen data yang tercatat lebih dari sekali
  tcpdump -r "$1" -nn -S "$2 and greater 100" 2>/dev/null | grep -o 'seq [0-9]*:[0-9]*' | sort | uniq -d | wc -l
}
uniq_payload() { # byte payload unik berdasarkan rentang sequence (retransmisi tidak dihitung dua kali)
  tcpdump -r "$1" -nn -S "$2" 2>/dev/null | grep -o 'seq [0-9]*:[0-9]*' | sort -u | awk -F'[ :]' '{s+=$3-$2} END{print s+0}'
}
payload() { # payload <pcap> <filter> -> jumlah byte payload TCP
  tcpdump -r "$1" -nn "$2" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="length"){gsub(",","",$(i+1)); s+=$(i+1)}} END{print s+0}'
}

ip netns exec rtr nft delete table inet labtest 2>/dev/null || true
# Firewall router (matriks zona) memblok port uji 9000/9001. Buka sementara, khusus host dan port uji;
# labtest_bersih menghapusnya lagi saat skrip selesai. T3 tetap memakai tabel labtest (dmz -> office 22).
if ip netns exec rtr nft list chain inet fw forward >/dev/null 2>&1; then
  ip netns exec rtr nft insert rule inet fw forward ip saddr 192.168.10.50 ip daddr 172.16.10.10 tcp dport 9000 accept comment '"labtest"'
  ip netns exec rtr nft insert rule inet fw forward ip saddr 172.16.20.10 ip daddr 203.0.113.66 tcp dport 9001 accept comment '"labtest"'
fi
ip netns exec sensor tcpdump -i sens0 -nn -s 0 -U -w "$OUT/sensor.pcap" 2>/dev/null & CAP=$!
ip netns exec inet   tcpdump -i i-edge -nn -s 0 -U -w "$OUT/inet.pcap"   2>/dev/null & CAP2=$!
ip netns exec office tcpdump -i o-rtr  -nn -s 0 -U -w "$OUT/office.pcap" 2>/dev/null & CAP3=$!
sleep 1

ip netns exec dmz  sh -c "timeout 15 nc -l -p 9000 > $OUT/rx1" & L1=$!; sleep 0.5
ip netns exec office sh -c "timeout 15 nc -q 1 172.16.10.10 9000 < $OUT/blob"; wait $L1

ip netns exec inet sh -c "timeout 15 nc -l -p 9001 > $OUT/rx2" & L2=$!; sleep 0.5
ip netns exec data sh -c "timeout 15 nc -q 1 203.0.113.66 9001 < $OUT/blob"; wait $L2

ip netns exec rtr nft -f - <<'EOF'
table inet labtest {
  chain forward_filter {
    type filter hook forward priority 0;
    ip saddr 172.16.10.0/24 ip daddr 192.168.10.0/24 tcp dport 22 counter drop
  }
}
EOF
ip netns exec dmz timeout 4 nc -z -w 2 192.168.10.50 22 >/dev/null 2>&1; T3RC=$?

sleep 1; kill $CAP $CAP2 $CAP3 2>/dev/null; sleep 1
S="$OUT/sensor.pcap"

[ "$(stat -c%s "$OUT/rx1")" = $SIZE ] && [ "$(stat -c%s "$OUT/rx2")" = $SIZE ] \
  && pass "transfer selesai utuh" || fail "transfer tidak utuh (rx1=$(stat -c%s "$OUT/rx1") rx2=$(stat -c%s "$OUT/rx2"))"

F1='src 192.168.10.50 and dst 172.16.10.10 and tcp dst port 9000'
b=$(uniq_payload "$S" "$F1"); ds=$(dups "$S" "$F1"); dsnd=$(dups "$OUT/office.pcap" "$F1")
# Segmen dobel hanya boleh ada kalau pengirim memang mengirim ulang (retransmisi), bukan karena mirror.
[ "$b" = $SIZE ] && [ "$ds" -le "$dsnd" ] && pass "T1 office->dmz terekam $b byte unik; dobel di sensor=$ds, retransmisi pengirim=$dsnd" \
  || fail "T1 unik=$b (harus $SIZE), dobel di sensor=$ds, retransmisi pengirim=$dsnd"

b=$(payload "$S" 'src 172.16.20.10 and dst 203.0.113.66 and tcp dst port 9001')
nat=$(tcpdump -r "$S" -nn 'src 203.0.113.1' 2>/dev/null | wc -l)
seen=$(tcpdump -r "$OUT/inet.pcap" -nn 'tcp dst port 9001' 2>/dev/null | awk '{print $3}' | sed 's/\.[0-9]*$//' | sort -u | tr '\n' ' ')
[ "$b" = $SIZE ] && [ "$nat" = 0 ] && [ "$seen" = "203.0.113.1 " ] \
  && pass "T2 sensor lihat 172.16.20.10 ($b byte), internet lihat NAT $seen" \
  || fail "T2 sensor_bytes=$b paket_ber-IP-NAT_di_sensor=$nat internet_lihat=$seen"

syn=$(tcpdump -r "$S" -nn 'src 172.16.10.10 and tcp dst port 22 and tcp[tcpflags] & tcp-syn != 0' 2>/dev/null | wc -l)
ans=$(tcpdump -r "$S" -nn 'src 192.168.10.50 and tcp src port 22' 2>/dev/null | wc -l)
[ $T3RC -ne 0 ] && [ "$syn" -ge 1 ] && [ "$ans" = 0 ] \
  && pass "T3 koneksi diblok, sensor tetap mencatat $syn SYN, 0 jawaban" \
  || fail "T3 rc=$T3RC syn=$syn jawaban=$ans"

bad=$(tcpdump -r "$S" -nn -vv 2>/dev/null | grep -c incorrect)
big=$(tcpdump -r "$S" -nn -e 2>/dev/null | grep -o 'length [0-9]*:' | tr -dc '0-9\n' | sort -n | tail -1)
[ "$bad" = 0 ] && [ "${big:-0}" -le 1514 ] && pass "T4 checksum salah=0, frame terbesar=$big" \
  || fail "T4 checksum salah=$bad, frame terbesar=$big (offload masih nyala?)"

mac=$(ip -n office link show o-rtr | awk '/ether/{print $2}')
got=$(tcpdump -r "$S" -nn -e 'src 192.168.10.50' 2>/dev/null | awk '{print $2}' | sort -u | tr -d '\n')
[ "$got" = "$mac" ] && pass "T5 MAC office $mac terlihat di sensor" || fail "T5 MAC office=$mac, di sensor=$got"

echo "selesai: $FAILS gagal"; exit $FAILS
