#!/usr/bin/env bash
# Pasang firewall router (dari zones.yaml#allowed_flows) dan port-forward edge.
# Aman dijalankan ulang; penggantian tabel atomik. Mode diambil dari /etc/nfw/fw-mode
# (audit = pelanggaran hanya dihitung, enforce = pelanggaran di-drop). Default: audit.
# Dipanggil otomatis oleh lab-up.sh; jalankan manual setelah zones.yaml atau mode berubah:
#   sudo /opt/nfw/lab/fw/fw-apply.sh
set -euo pipefail
DIR=/opt/nfw/lab/fw
ZONES=/opt/nfw/policy/zones.yaml
MODE=$([ -r /etc/nfw/fw-mode ] && tr -d "[:space:]" < /etc/nfw/fw-mode || true)
MODE=${MODE:-audit}
case "$MODE" in audit|enforce) ;; *) echo "isi /etc/nfw/fw-mode harus audit atau enforce" >&2; exit 1 ;; esac

OUT=$(mktemp)
trap 'rm -f "$OUT"' EXIT
python3 "$DIR/gen-rtr-fw.py" "$ZONES" "$MODE" > "$OUT"
ip netns exec rtr nft -c -f "$OUT"            # cek dulu; kalau salah, firewall lama tetap utuh
ip netns exec rtr nft -f "$OUT"
ip netns exec edge nft -f "$DIR/edge-portforward.nft"
echo "firewall router terpasang: mode=$MODE, $(grep -c 'counter accept' "$OUT") alur diizinkan"
[ -x /opt/nfw/response/nfw_respon.py ] && /opt/nfw/response/nfw_respon.py pulihkan || echo "PERINGATAN: gagal memulihkan blokir respon" >&2
