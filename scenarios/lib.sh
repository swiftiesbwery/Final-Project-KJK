# scenarios/lib.sh - fungsi bersama untuk semua skrip kartu (di-source, bukan dijalankan).
#
# Isinya:
#   1. Pengaman: skenario hanya boleh jalan dari namespace lab dan ke IP lab.
#   2. Run log (/var/log/nfw-scenarios/runs.jsonl): "kunci jawaban" untuk harness.
#      Setiap tes menulis baris start & end berisi ID tes, POL yang diharapkan, host, waktu UTC.
#   3. Pembersihan otomatis saat skrip selesai atau dihentikan (Ctrl+C).

set -euo pipefail

RUNLOG_DIR=/var/log/nfw-scenarios
RUNLOG="$RUNLOG_DIR/runs.jsonl"
EMPTY_JSON='{}'

# Namespace lab yang boleh dipakai sebagai sumber serangan.
LAB_NS="office office2 office3 dmz data"

# IP setiap host lab (MAC & IP tetap di lab v2).
declare -A HOST_IP=(
  [office]=192.168.10.50 [office2]=192.168.10.51 [office3]=192.168.10.52
  [dmz]=172.16.10.10 [data]=172.16.20.10
)

die() { echo "GAGAL: $*" >&2; exit 2; }
now_utc() { date -u +%Y-%m-%dT%H:%M:%SZ; }

require_root() { [ "$(id -u)" -eq 0 ] || die "jalankan dengan sudo"; }

# Pengaman 1: host sumber harus namespace lab yang dikenal dan sedang ada.
guard_host() {
  local h="$1"
  [[ " $LAB_NS " == *" $h "* ]] || die "host '$h' bukan namespace lab ($LAB_NS)"
  ip netns list | awk '{print $1}' | grep -qx "$h" || die "namespace '$h' tidak ada (lab mati?)"
}

# Pengaman 2: tujuan harus IP lab. Mencegah skenario nyasar ke internet sungguhan.
guard_dst() {
  local d="$1"
  [[ "$d" =~ ^203\.0\.113\.[0-9]{1,3}$ || "$d" =~ ^192\.168\.10\.[0-9]{1,3}$ || "$d" =~ ^172\.16\.(10|20)\.[0-9]{1,3}$ ]] \
    || die "tujuan '$d' bukan IP lab"
}

# Jalankan perintah dari dalam "komputer tiruan" (namespace).
in_ns() { local h="$1"; shift; ip netns exec "$h" "$@"; }

# ID tes unik: T-POL02-20261216T090000Z
new_test_id() { echo "T-${1/-/}-$(date -u +%Y%m%dT%H%M%SZ)"; }

# Tulis baris run log. Argumen: event test_id pol card host src_ip dst extra_json
runlog() {
  mkdir -p "$RUNLOG_DIR"
  printf '{"ts":"%s","event":"%s","test_id":"%s","expect_pol":"%s","card":"%s","host":"%s","src_ip":%s,"dst":"%s","extra":%s}\n' \
    "$(now_utc)" "$1" "$2" "$3" "$4" "$5" "$6" "$7" "${8:-$EMPTY_JSON}" >> "$RUNLOG"
}

# Mulai tes: cetak info, tulis "start", pasang trap supaya "end" tetap tertulis walau Ctrl+C.
TEST_ID="" ; T_POL="" ; T_CARD="" ; T_HOST="" ; T_SRC="null" ; T_DST="" ; T_STATUS="aborted"
test_begin() {
  T_POL="$1"; T_CARD="$2"; T_HOST="$3"; T_DST="$4"
  local ip="${HOST_IP[$T_HOST]:-}"
  T_SRC="null"; [ -n "$ip" ] && T_SRC="\"$ip\""
  TEST_ID=$(new_test_id "$T_POL")
  runlog start "$TEST_ID" "$T_POL" "$T_CARD" "$T_HOST" "$T_SRC" "$T_DST" "${5:-$EMPTY_JSON}"
  trap 'test_finish' EXIT
  trap 'echo; echo "dihentikan"; exit 130' INT TERM
  echo "== $TEST_ID  ($T_CARD, harapan alert $T_POL dari $T_HOST ${ip:-}) mulai $(now_utc)"
}
test_finish() {
  local rc=$?
  type cleanup >/dev/null 2>&1 && cleanup || true
  [ "$rc" -eq 0 ] && T_STATUS="done"
  runlog end "$TEST_ID" "$T_POL" "$T_CARD" "$T_HOST" "$T_SRC" "$T_DST" "{\"status\":\"$T_STATUS\"}"
  echo "== $TEST_ID selesai ($T_STATUS) $(now_utc). Baris conn.log/dns.log muncul +-30 dtk setelah koneksi ditutup."
}
