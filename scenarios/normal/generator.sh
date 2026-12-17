#!/usr/bin/env bash
# Generator trafik normal - Network Flow Watch (pemilik: Azza, Orang 5)
#
# Tujuan: membuat aktivitas kantor yang WAJAR di dalam lab, terus-menerus, supaya
#   1) engine (Aura) punya data baseline "seperti apa normal itu";
#   2) kita bisa menguji false positive dengan aktivitas SAH yang MIRIP serangan;
#   3) lab tidak pernah sepi (POL-07 tidak salah mengira sensor mati).
#
# Semua aktivitas jalan di namespace lab lewat `ip netns exec`, dan hanya ke host lab
# (web, db, atau domain *.test). Tujuan lain ditolak oleh check_url.
# Dijalankan sebagai root oleh service nfw-generator.
#
# Pemakaian:
#   generator.sh run          jalan terus (dipakai systemd)
#   generator.sh selftest     coba setiap aktivitas SEKALI, tampilkan hasilnya
#   generator.sh backup-now   jalankan backup "malam" sekarang (untuk uji siang hari)
#
# Setiap aktivitas dicatat satu baris JSON di $RUNLOG. Ini "kunci jawaban" untuk harness:
#   {"ts":"2026-12-15T01:30:00Z","kind":"normal|lookalike","pol":"-|POL-01|POL-02|POL-03",
#    "host":"office","what":"GET https://www.test/","rc":0}
# kind=lookalike + pol = aktivitas sah yang sengaja mirip pola POL tersebut.

set -u   # error kalau ada variabel yang belum diisi.
         # Sengaja TANPA "set -e": satu curl gagal tidak boleh mematikan seluruh generator.

RUNLOG="${RUNLOG:-/var/log/nfw-generator/activity.jsonl}"
STATE_DIR="${STATE_DIR:-/var/lib/nfw-generator}"
OFFICE_HOSTS="office office2 office3"
TZ_POLICY="Asia/Jakarta"                 # sama dengan field timezone di policy.yaml
BACKUP_SIZE_BYTES=80000000               # 80 MB: di atas min_bytes_out_bytes POL-01 (50 MB)
BACKUP_URL="https://backup.test/upload"  # TODO(Sabil): pastikan cara upload yang diterima backup.test
HEALTH_INTERVAL=30                       # detik, SENGAJA tepat (teratur seperti beacon)

mkdir -p "$(dirname "$RUNLOG")" "$STATE_DIR"

# ---------- alat bantu ----------

log() { # log <kind> <pol> <host> <what> <rc>
  printf '{"ts":"%s","kind":"%s","pol":"%s","host":"%s","what":"%s","rc":%s}\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$1" "$2" "$3" "$4" "$5" >> "$RUNLOG"
}

check_url() { # hanya boleh ke host lab: web, db, atau domain *.test
  local host=${1#*://}       # buang "https://"
  host=${host%%/*}           # buang path "/..."
  host=${host%%:*}           # buang port ":443"
  case "$host" in
    web|db|*.test) return 0 ;;
    *) return 1 ;;
  esac
}

fetch() { # fetch <namespace> <url> [kind] [pol]  -> satu permintaan web dari host itu
  local ns=$1 url=$2 kind=${3:-normal} pol=${4:--} rc
  if ! check_url "$url"; then
    log "$kind" "$pol" "$ns" "DITOLAK $url" 99
    return
  fi
  ip netns exec "$ns" curl -sk -o /dev/null --max-time 15 "$url"
  rc=$?
  log "$kind" "$pol" "$ns" "GET $url" "$rc"
}

pause() { # pause <min> <max> : tidur acak antara min dan max detik
  sleep $(( $1 + RANDOM % ($2 - $1 + 1) ))
}

work_hours() { # benar kalau sekarang jam kerja 07:00-17:59 WIB
  local h
  h=$(TZ=$TZ_POLICY date +%H)
  [ "$h" -ge 7 ] && [ "$h" -lt 18 ]
}

# ---------- aktivitas normal ----------

cdn_long_name() { # nama CDN panjang & acak yang SAH -> mirip DNS smuggling (uji FP POL-03)
  local id
  id=$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')   # 32 karakter hex
  fetch "$1" "https://${id}.cdn.test/" lookalike POL-03
}

office_worker() { # satu PC karyawan: buka web internal, web internet, gambar CDN
  local ns=$1
  while true; do
    if work_hours; then
      case $(( RANDOM % 5 )) in
        0) fetch "$ns" "http://web/" ;;
        1) fetch "$ns" "https://web/" ;;
        2) fetch "$ns" "https://www.test/" ;;
        3) fetch "$ns" "https://img$(( RANDOM % 20 )).cdn.test/" ;;
        4) cdn_long_name "$ns" ;;
      esac
      pause 20 90        # jam kerja: sibuk, jeda ACAK (beda dengan beacon yang teratur)
    else
      fetch "$ns" "https://www.test/"
      pause 300 900      # di luar jam kerja: jarang
    fi
  done
}

web_to_db() { # aplikasi web di DMZ membaca database (satu-satunya jalur ke DB yang diizinkan)
  local rc
  while true; do
    ip netns exec dmz env PGPASSFILE=/etc/nfw/db/app.pgpass \
      psql -h db -U app -d appdb -tAc "select 1" > /dev/null 2>&1
    rc=$?
    log normal - dmz "SQL db:5432" "$rc"
    if work_hours; then pause 10 60; else pause 120 300; fi
  done
}

update_check() { # cek update tiap ~1 jam dari tiap PC (periodik tapi terlalu jarang untuk POL-02)
  local ns
  while true; do
    for ns in $OFFICE_HOSTS; do fetch "$ns" "https://update.test/"; done
    pause 3000 3600
  done
}

health_check() { # monitoring: cek web TEPAT tiap 30 detik -> mirip beaconing (uji FP POL-02)
  while true; do
    fetch office3 "http://web/" lookalike POL-02
    sleep "$HEALTH_INTERVAL"
  done
}

run_backup() { # backup server data ke cloud (backup.test:443) -> mirip Night upload (uji FP POL-01)
  local rc
  head -c "$BACKUP_SIZE_BYTES" /dev/urandom | \
    ip netns exec data curl -sk -o /dev/null --max-time 300 -H "Expect:" \
      -T - "$BACKUP_URL/data-$(date -u +%Y%m%dT%H%M%SZ).bin"
  rc=$?
  log lookalike POL-01 data "PUT $BACKUP_URL ($BACKUP_SIZE_BYTES byte)" "$rc"
}

nightly_backup() { # jalankan run_backup sekali sehari pukul 01:30 WIB
  local today
  while true; do
    today=$(TZ=$TZ_POLICY date +%F)
    if [ "$(TZ=$TZ_POLICY date +%H)" = "01" ] && [ "$(TZ=$TZ_POLICY date +%M)" -ge 30 ] \
       && [ "$(cat "$STATE_DIR/last-backup" 2>/dev/null)" != "$today" ]; then
      run_backup
      echo "$today" > "$STATE_DIR/last-backup"   # disimpan di disk: restart tidak membuat backup dobel
    fi
    sleep 30
  done
}

# ---------- mode ----------

lab_ready() { # semua namespace yang dipakai harus ada
  local ns
  for ns in $OFFICE_HOSTS dmz data; do
    ip netns list | grep -qw "$ns" || { echo "namespace $ns belum ada (lab mati?)" >&2; return 1; }
  done
}

selftest() { # coba setiap aktivitas sekali, tampilkan rc (0 = berhasil)
  local before
  before=0
  [ -f "$RUNLOG" ] && before=$(wc -l < "$RUNLOG")   # file belum ada saat run pertama
  fetch office  "http://web/"
  fetch office  "https://web/"
  fetch office2 "https://www.test/"
  fetch office2 "https://img1.cdn.test/"
  cdn_long_name office3
  fetch office3 "https://update.test/"
  fetch office  "https://contoh-tidak-boleh.com/"      # harus DITOLAK (rc 99)
  ip netns exec dmz env PGPASSFILE=/etc/nfw/db/app.pgpass \
    psql -h db -U app -d appdb -tAc "select 1" > /dev/null 2>&1
  log normal - dmz "SQL db:5432" $?
  echo "hasil selftest (rc 0 = berhasil, 99 = sengaja ditolak, lainnya = gagal):"
  tail -n +"$(( before + 1 ))" "$RUNLOG"
}

case "${1:-run}" in
  run)
    lab_ready || exit 1          # systemd akan mencoba lagi (Restart=always)
    log normal - generator "start" 0
    for ns in $OFFICE_HOSTS; do office_worker "$ns" & done
    web_to_db &
    update_check &
    health_check &
    nightly_backup &
    wait                         # tunggu semua loop; berhenti kalau service di-stop
    ;;
  selftest)   lab_ready && selftest ;;
  backup-now) lab_ready && run_backup && tail -n 1 "$RUNLOG" ;;
  *) echo "pakai: $0 [run|selftest|backup-now]" >&2; exit 1 ;;
esac
