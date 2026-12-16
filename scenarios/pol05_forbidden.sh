#!/usr/bin/env bash
# Tes POL-05: alur antar-zona yang SENGAJA ditolak matriks zones.yaml.
# Firewall router harus memblok (mode enforce) dan sensor tetap mencatat percobaannya (S0/REJ).
#   a) office -> database langsung (172.16.20.10:5432)
#   b) office -> DNS langsung ke internet (203.0.113.66:53), bukan lewat resolver
#   c) data   -> internet port 80 (data hanya boleh 443 keluar)
#
# Pakai:  sudo scenarios/pol05_forbidden.sh [a|b|c|all]
source "$(dirname "$(readlink -f "$0")")/lib.sh"
require_root
WHICH=${1:-all}

try() {  # host dst port proto label
  local host=$1 dst=$2 port=$3 proto=$4 label=$5 rc
  guard_host "$host" ; guard_dst "$dst"
  (
    test_begin POL-05 forbidden_flow "$host" "$dst:$port" "{\"case\":\"$label\",\"proto\":\"$proto\"}"
    if [ "$proto" = udp ]; then
      in_ns "$host" dig @"$dst" +time=2 +tries=1 www.test >/dev/null 2>&1 && rc=0 || rc=$?
    else
      in_ns "$host" timeout 4 bash -c "</dev/tcp/$dst/$port" 2>/dev/null && rc=0 || rc=$?
    fi
    if [ "$rc" -eq 0 ]; then echo "  $label: TERSAMBUNG (firewall masih mode audit?)"
    else echo "  $label: diblok/gagal (yang diharapkan saat enforce)"; fi
  )
  sleep 2
}

case "$WHICH" in a|all) try office 172.16.20.10 5432 tcp office_to_db ;; esac
case "$WHICH" in b|all) try office 203.0.113.66 53 udp office_dns_direct ;; esac
case "$WHICH" in c|all) try data 203.0.113.80 80 tcp data_to_internet_80 ;; esac
