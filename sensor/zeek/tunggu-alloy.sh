#!/bin/sh
# Dipanggil sebelum simpan-sisa-log.sh. Alloy harus sudah jalan dan sudah menghabiskan sisa
# log lama SEBELUM log itu dipindah. Kalau tidak, Alloy (yang mengingat posisi baca per nama
# file) melompat ke posisi lama di file BARU: baris awal hilang dan satu baris terpotong.
# Terjadi saat reboot 14 Des 15:43 UTC (conn.log dan stats.log).
i=0
while [ "$i" -lt 60 ]; do
  if curl -sf -o /dev/null http://127.0.0.1:12345/-/ready; then
    sleep 5          # beri waktu Alloy membaca sisa baris file lama
    exit 0
  fi
  i=$((i + 1)); sleep 1
done
echo "PERINGATAN: Alloy belum siap setelah 60 detik; Zeek tetap dinyalakan (risiko baris hilang)" >&2
exit 0               # jangan sampai sensor gagal menyala hanya karena Alloy bermasalah
