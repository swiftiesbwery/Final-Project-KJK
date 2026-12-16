#!/usr/bin/env bash
# Dipanggil otomatis oleh nfcapd (-x) setiap selesai rotasi 1 menit.
# nfdump 1.7.3 -o json mencetak "{...},\n{...}" tanpa [ ] (dan "No matching flows" saat kosong).
set -euo pipefail
FILE="${1:-}"
OUT="/var/log/nfw/netflow/summary.jsonl"
[ -f "$FILE" ] || exit 0
RAW="$(nfdump -q -r "$FILE" -o json 2>/dev/null || true)"
case "$RAW" in
  "{"*) printf '[%s]\n' "$RAW" | jq -c '.[]' >> "$OUT" ;;
  *)    exit 0 ;;
esac
chmod 644 "$OUT" 2>/dev/null || true
