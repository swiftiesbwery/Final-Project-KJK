#!/usr/bin/env bash
# Kartu BEACONING (POL-02, ATT&CK T1071).
# Meniru malware di PC kantor yang "lapor ke bos" (server penyerang) dengan jarak sangat teratur.
#
# Pakai:  sudo scenarios/beaconing.sh [--host office] [--interval 10] [--count 12] [--dst 203.0.113.66]
# Default 12 koneksi x 10 dtk = +-2 menit. POL-02 butuh >= 10 koneksi dalam 15 menit dengan
# interval 5s-10m dan variasi interval (CV) <= 0.2.
# Cooldown engine 10 menit per (policy+src+dst): ulangi tes dengan --host lain (office2/office3)
# atau tunggu > 10 menit, supaya alert ke-2 tidak "hilang".
source "$(dirname "$(readlink -f "$0")")/lib.sh"

HOST=office ; INTERVAL=10 ; COUNT=12 ; DST=203.0.113.66 ; PORT=80
while [ $# -gt 0 ]; do
  case "$1" in
    --host) HOST=$2; shift 2 ;;
    --interval) INTERVAL=$2; shift 2 ;;
    --count) COUNT=$2; shift 2 ;;
    --dst) DST=$2; shift 2 ;;
    *) die "opsi tidak dikenal: $1" ;;
  esac
done

require_root ; guard_host "$HOST" ; guard_dst "$DST"
[ "$INTERVAL" -ge 5 ] || die "interval minimal 5 dtk (batas min_interval POL-02)"

test_begin POL-02 beaconing "$HOST" "$DST:$PORT" "{\"interval_s\":$INTERVAL,\"count\":$COUNT}"
ok=0
for i in $(seq 1 "$COUNT"); do
  code=$(in_ns "$HOST" curl -s -o /dev/null -w '%{http_code}' --max-time 5 "http://$DST/" || true)
  [ "$code" != "000" ] && ok=$((ok+1))
  echo "beacon $i/$COUNT  $(date -u +%H:%M:%S)  http=$code"
  [ "$i" -lt "$COUNT" ] && sleep "$INTERVAL"
done
echo "koneksi berhasil: $ok/$COUNT"
[ "$ok" -ge 10 ] || die "kurang dari 10 koneksi berhasil (firewall/lab?)"
