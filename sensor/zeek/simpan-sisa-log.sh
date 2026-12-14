#!/bin/sh
# Dijalankan sebelum Zeek menyala (ExecStartPre).
# Zeek yang baru berhenti bisa meninggalkan log di current/ berisi koneksi terakhirnya
# (ditulis SETELAH rotasi). Zeek yang baru akan menimpa file itu, jadi pindahkan dulu ke arsip.
sleep 2   # beri waktu Alloy (cek tiap 250 ms) membaca baris terakhir sebelum file dipindah
ts=$(date -u +%Y-%m-%d-%H-%M-%S)
for f in /var/log/zeek/current/*.log; do
  [ -e "$f" ] || continue
  mv "$f" "/var/log/zeek/archive/$(basename "$f" .log).sisa-$ts.log"
done
