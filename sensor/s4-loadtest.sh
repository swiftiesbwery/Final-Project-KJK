#!/usr/bin/env bash
# Spike S4: Uji beban sensor gabungan (Zeek + Suricata + pcap-ring + NetFlow) di dalam lab.
# Semua trafik 100% di dalam namespace lab (office -> inet:18080 & office -> dmz:53).
set -euo pipefail

DURATION="${DURATION:-1800}"     # default 30 menit (1800 detik)
INTERVAL="${INTERVAL:-60}"       # catat metrik tiap 60 detik
RATE_KBPS="${RATE_KBPS:-2000}"   # ~2000 KB/s (~16 Mbps)
OUT_CSV="${OUT_CSV:-/tmp/s4-metrics.csv}"

PIDS=()
cleanup() {
  for p in "${PIDS[@]}"; do
    kill "$p" 2>/dev/null || true
  done
  wait 2>/dev/null || true
}
trap cleanup EXIT INT TERM

# 1. Server TCP sink sementara di namespace inet (203.0.113.66:18080)
ip netns exec inet python3 -c '
import socket, threading
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("203.0.113.66", 18080))
s.listen(32)
def handle(c):
    with c:
        while c.recv(65536):
            pass
while True:
    c, _ = s.accept()
    threading.Thread(target=handle, args=(c,), daemon=True).start()
' &
PIDS+=($!)
sleep 1

# 2. Generator TCP di namespace office (~RATE_KBPS KB/s, koneksi baru tiap 5 detik)
ip netns exec office python3 -c "
import socket, time
end = time.time() + $DURATION
chunk = b'X' * 32768
target_bps = $RATE_KBPS * 1024
while time.time() < end:
    try:
        with socket.create_connection(('203.0.113.66', 18080), timeout=5) as s:
            conn_end = min(end, time.time() + 5)
            sent = 0
            t0 = time.time()
            while time.time() < conn_end:
                s.sendall(chunk)
                sent += len(chunk)
                elapsed = time.time() - t0
                expected = sent / target_bps
                if expected > elapsed:
                    time.sleep(expected - elapsed)
    except OSError:
        time.sleep(0.5)
" &
PIDS+=($!)

# 3. Query DNS ringan (1 query/detik) di dalam lab
ip netns exec office bash -c "
end=\$((SECONDS + $DURATION))
i=0
while [ \$SECONDS -lt \$end ]; do
  dig @172.16.10.53 +time=1 +tries=1 \"s4-\${i}.lab.local\" >/dev/null 2>&1 || true
  i=\$((i + 1))
  sleep 1
done
" &
PIDS+=($!)

svc_mb() {
  local b
  b="$(systemctl show -p MemoryCurrent --value "$1" 2>/dev/null || echo 0)"
  if [[ "$b" =~ ^[0-9]+$ ]]; then
    awk -v v="$b" 'BEGIN{printf "%.1f", v/1048576}'
  else
    echo "0"
  fi
}

echo "ts_utc,mem_used_mb,mem_avail_mb,load_1m,zeek_mb,suricata_mb,pcap_mb,nfcapd_mb,fprobe_mb,disk_pct,suri_pkts_delta,suri_drops_delta,zeek_loss_pct,zeek_acks" > "$OUT_CSV"

echo "[S4] Mulai uji beban ${DURATION}s (~${RATE_KBPS} KB/s TCP + DNS), output: $OUT_CSV"
START_TS=$SECONDS
while [ $((SECONDS - START_TS)) -lt "$DURATION" ]; do
  sleep "$INTERVAL"
  TS="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  read -r MEM_USED MEM_AVAIL < <(free -m | awk '/^Mem:/ {print $3, $7}')
  LOAD1="$(awk '{print $1}' /proc/loadavg)"
  DISK_PCT="$(df --output=pcent / | tail -n 1 | tr -dc '0-9')"

  SURI_STAT="$(tail -n 200 /var/log/suricata/eve.json 2>/dev/null | jq -r 'select(.event_type=="stats") | "\(.stats.capture.kernel_packets_delta // 0) \(.stats.capture.kernel_drops_delta // 0)"' | tail -n 1 || true)"
  read -r SURI_PKTS SURI_DROPS <<< "${SURI_STAT:-0 0}"

  ZEEK_STAT="$(tail -n 5 /var/log/zeek/current/capture_loss.log 2>/dev/null | jq -r '"\(.percent_lost // 0) \(.acks // 0)"' | tail -n 1 || true)"
  read -r ZEEK_LOSS ZEEK_ACKS <<< "${ZEEK_STAT:-0 0}"

  LINE="$TS,$MEM_USED,$MEM_AVAIL,$LOAD1,$(svc_mb zeek-sensor),$(svc_mb suricata-sensor),$(svc_mb pcap-ring),$(svc_mb netflow-collector),$(svc_mb netflow-exporter),$DISK_PCT,$SURI_PKTS,$SURI_DROPS,$ZEEK_LOSS,$ZEEK_ACKS"
  echo "$LINE" | tee -a "$OUT_CSV"
done

echo "[S4] Uji beban selesai. Cek OOM & kesehatan sensor:"
dmesg | grep -i -E "killed process|oom" || echo "OK: 0 OOM"
python3 /opt/nfw/sensor/health/sensor_health.py
